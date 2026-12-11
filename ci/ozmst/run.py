#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build and run the scoped Ozmst core/provider suite without an application server."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import urllib.request

DEPENDENCIES = {
    "junit-4.13.2.jar": ("https://repo.maven.apache.org/maven2/junit/junit/4.13.2/junit-4.13.2.jar",
                         "8e495b634469d64fb8acfa3495a065cbacc8a0fff55ce1e31007be4c16dc57d3"),
    "hamcrest-core-1.3.jar": ("https://repo.maven.apache.org/maven2/org/hamcrest/hamcrest-core/1.3/hamcrest-core-1.3.jar",
                              "66fdef91e9739348df7a096aa384a5685f4e875584cce89386a7a47251c4d8e9"),
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def junit_count(text):
    match = re.search(r"^OK \((\d+) tests?\)$", text, re.MULTILINE)
    if not match or int(match.group(1)) < 76:
        raise ValueError("Expected at least 76 executed passing scoped JUnit tests")
    return int(match.group(1))


def checked_dependency(name, destination, cache):
    url, expected = DEPENDENCIES[name]
    path = cache / name if cache else destination / name
    if not cache:
        with urllib.request.urlopen(url, timeout=45) as response, path.open("xb") as output:
            shutil.copyfileobj(response, output)
    if sha(path) != expected:
        raise ValueError("Dependency checksum mismatch: " + name)
    return path.resolve()


def run(command, root, output, label, records):
    print("Running " + label, flush=True)
    log = output / (label + ".log")
    with log.open("w", encoding="utf-8") as stream:
        result = subprocess.run([str(x) for x in command], cwd=root, stdin=subprocess.DEVNULL,
                                stdout=stream, stderr=subprocess.STDOUT, timeout=600)
    records.append({"step": label, "argv": [str(x) for x in command], "exit_code": result.returncode})
    text = log.read_text(encoding="utf-8", errors="replace")
    if result.returncode:
        raise RuntimeError(label + " failed:\n" + "\n".join(text.splitlines()[-55:]))
    return text


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="New directory outside the checkout")
    parser.add_argument("--java-home", type=Path, help="Defaults to JAVA_HOME or javac on PATH")
    parser.add_argument("--dependency-directory", type=Path, help="Offline directory with exact verified jars")
    parser.add_argument("--expected-java-major", type=int, choices=(8, 17, 21))
    args = parser.parse_args(argv)
    here = Path(__file__).resolve().parent
    root = here.parents[1]
    output = args.output.resolve()
    if output.is_relative_to(root):
        raise ValueError("Output must be outside the source checkout")
    output.mkdir(parents=True)
    records = []
    try:
        home = args.java_home or (Path(os.environ["JAVA_HOME"]) if "JAVA_HOME" in os.environ else None)
        if home is None:
            compiler = shutil.which("javac")
            if not compiler:
                raise ValueError("No javac available")
            home = Path(compiler).resolve().parent.parent
        home = home.resolve()
        suffix = ".exe" if os.name == "nt" else ""
        java, javac = home / "bin" / ("java" + suffix), home / "bin" / ("javac" + suffix)
        version = run([javac, "-version"], root, output, "compiler-version", records)
        match = re.search(r"javac (?:1\.)?(\d+)", version)
        if not match:
            raise ValueError("Unrecognized javac version")
        major = int(match.group(1))
        if major < 8 or (args.expected_java_major and major != args.expected_java_major):
            raise ValueError("Unexpected Java compiler version")
        runtime = run([java, "-version"], root, output, "runtime-version", records)
        runtime_match = re.search(r'version "(?:1\.)?(\d+)', runtime)
        if not runtime_match or int(runtime_match.group(1)) != major:
            raise ValueError("Java runtime/compiler major versions differ")
        dependencies = output / "dependencies"
        dependencies.mkdir()
        jars = [checked_dependency(name, dependencies, args.dependency_directory) for name in DEPENDENCIES]
        manifest = json.loads((here / "corpus-manifest.json").read_text(encoding="utf-8"))
        for name, info in manifest["files"].items():
            if sha(here / name) != info["sha256"]:
                raise ValueError("Corpus/runner checksum mismatch: " + name)
        classes = output / "classes"
        classes.mkdir()
        tests = sorted((root / "prov/src/test/java/org/bouncycastle/jce/provider/test").glob("OZMST*Test.java"))
        if not tests or "OZMST286Algorithm2DomainTest" not in [p.stem for p in tests]:
            raise ValueError("Required Ozmst domain test class missing")
        suite = root / "prov/src/test/java/org/bouncycastle/jce/provider/test/AllTestsOZMST.java"
        if not suite.is_file():
            raise ValueError("Upstream-discovered Ozmst suite is missing")
        registered = re.findall(r"\b(OZMST\w*Test)\.class\b", suite.read_text(encoding="utf-8"))
        if len(registered) != len(tests) or set(registered) != {p.stem for p in tests}:
            raise ValueError("Ozmst suite must register every scoped test exactly once")
        sources = sorted((root / "core/src/main/java").rglob("*.java"))
        sources += sorted((root / "prov/src/main/java").rglob("*.java"))
        sources += tests + [suite, root / "core/src/test/java/org/bouncycastle/crypto/test/GOST28147Test.java"]
        sources += sorted((here / "runners").glob("*.java"))
        response = output / "sources.list"
        response.write_text("\n".join('"' + p.as_posix().replace('"', '\\"') + '"' for p in sources) + "\n", encoding="utf-8")
        cp = os.pathsep.join(str(p) for p in [classes] + jars)
        sourcepath = os.pathsep.join(str(root / p) for p in ["core/src/main/java", "prov/src/main/java",
                                                                     "core/src/test/java", "prov/src/test/java"])
        target = ["--release", "8"] if major >= 9 else ["-source", "1.8", "-target", "1.8"]
        run([javac, "-J-Xmx2g", "-J-Dfile.encoding=UTF-8"] + target + ["-encoding", "UTF-8", "-cp", cp,
             "-sourcepath", sourcepath, "-d", classes, "@" + str(response)], root, output, "compile", records)
        shutil.copytree(root / "prov/src/test/resources", classes, dirs_exist_ok=True)
        count = junit_count(run([java, "-cp", cp, "org.junit.runner.JUnitCore",
                                "org.bouncycastle.jce.provider.test.AllTestsOZMST"],
                                root, output, "junit", records))
        gost = run([java, "-cp", cp, "org.bouncycastle.crypto.test.GOST28147Test"], root, output, "gost", records)
        if "GOST28147: Okay" not in gost.splitlines():
            raise ValueError("GOST regression did not report a pass")
        for entry in manifest["runs"]:
            text = run([java, "-cp", cp, entry["class"], here / entry["fixture"]],
                       root, output, entry["label"], records)
            if entry["success_line"] not in text.splitlines():
                raise ValueError("Missing full-corpus result: " + entry["label"])
        classfiles = list(classes.rglob("*.class"))
        if not classfiles or any(struct.unpack(">H", p.read_bytes()[6:8])[0] != 52 for p in classfiles):
            raise ValueError("Expected Java 8 class-file major version 52")
        report = {"complete": True, "compiler": version.strip(), "runtime": runtime.strip(),
                  "junit_tests": count, "corpus_cases": sum(r["cases"] for r in manifest["runs"]),
                  "corpus_cases_overlap": True, "classfiles_major_52": len(classfiles),
                  "dependencies": {p.name: sha(p) for p in jars}, "commands": records,
                  "scope": "Scoped Ozmst core/provider and shared corpus; not full BC CI or production conformance"}
        (output / "validation.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({k: v for k, v in report.items() if k != "commands"}, indent=2), flush=True)
        return 0
    except Exception as error:
        (output / "validation.json").write_text(json.dumps({"complete": False, "error": str(error),
                                                           "commands": records}, indent=2) + "\n", encoding="utf-8")
        raise


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
