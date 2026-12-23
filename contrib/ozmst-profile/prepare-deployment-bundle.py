"""Build unsigned local test JARs from the reviewed BC Java class outputs."""
import json
import struct
import sys
import zipfile
from pathlib import Path

work=Path(sys.argv[1])
base_classes=Path(sys.argv[2])
overlay_classes=Path(sys.argv[3])
base_sources=Path(sys.argv[4])
fork_sources=Path(sys.argv[5])
fixture=Path(sys.argv[6])
module_roots={"core":"bcprov","prov":"bcprov","util":"bcutil","pkix":"bcpkix"}
module_names={"bcprov":"org.bouncycastle.provider","bcutil":"org.bouncycastle.util","bcpkix":"org.bouncycastle.pkix"}

def source_name(data):
    """Extract the classfile SourceFile attribute for package-private classes."""
    pos=8
    def u1():
        nonlocal pos
        v=data[pos];pos+=1;return v
    def u2():
        nonlocal pos
        v=struct.unpack_from(">H",data,pos)[0];pos+=2;return v
    def u4():
        nonlocal pos
        v=struct.unpack_from(">I",data,pos)[0];pos+=4;return v
    cp=[None]*u2()
    i=1
    while i<len(cp):
        tag=u1()
        if tag==1:
            length=u2();cp[i]=data[pos:pos+length].decode("utf-8",errors="replace");pos+=length
        elif tag in (3,4,9,10,11,12,17,18):
            pos+=4
        elif tag in (5,6):
            pos+=8;i+=1
        elif tag in (7,8,16,19,20):
            pos+=2
        elif tag==15:
            pos+=3
        else:
            raise ValueError(f"Unexpected constant pool tag {tag}")
        i+=1
    pos+=6
    interfaces=u2();pos+=2*interfaces
    for _ in range(2):
        for _ in range(u2()):
            pos+=6
            for _ in range(u2()):
                pos+=2
                length=u4();pos+=length
    for _ in range(u2()):
        name=cp[u2()];length=u4()
        if name=="SourceFile" and length==2:
            return cp[u2()]
        pos+=length
    return None

source_map={}
for root,module in module_roots.items():
    for checkout in (base_sources,fork_sources):
        src=checkout/root/"src/main/java"
        for path in src.rglob("*.java"):
            if path.name!="module-info.java":
                rel=path.relative_to(src).as_posix()
                old=source_map.setdefault(rel,module)
                if old!=module:
                    raise ValueError(f"Source appears in multiple modules: {rel}")

classes={module:{} for module in module_names}
for root in (base_classes,overlay_classes):
    for path in root.rglob("*.class"):
        rel=path.relative_to(root).as_posix()
        if not rel.startswith("org/bouncycastle/"):
            continue
        data=path.read_bytes()
        source=source_name(data)
        if not source:
            continue
        key=rel.rsplit("/",1)[0]+"/"+source
        module=source_map.get(key)
        if module:
            classes[module][rel]=data

for module,entries in classes.items():
    output=work/(module+".jar")
    with zipfile.ZipFile(work/"stock"/(module+"-root.jar")) as stock, zipfile.ZipFile(output,"w",zipfile.ZIP_DEFLATED) as z:
        manifest=f"Manifest-Version: 1.0\r\nAutomatic-Module-Name: {module_names[module]}\r\nImplementation-Version: 1.86.99-ozmst-local\r\n\r\n"
        z.writestr("META-INF/MANIFEST.MF",manifest)
        for item in stock.infolist():
            name=item.filename
            if item.is_dir() or name.endswith(".class") or name.startswith("META-INF/versions/") or name=="META-INF/MANIFEST.MF":
                continue
            if name.startswith("META-INF/") and name.upper().endswith((".SF",".RSA",".DSA",".EC")):
                continue
            z.writestr(name,stock.read(item))
        for name,data in sorted(entries.items()):
            z.writestr(name,data)
        original={name for name in stock.namelist() if name.endswith(".class") and not name.startswith("META-INF/versions/")}
        missing=sorted(original-set(entries))
        (work/(module+"-missing.txt")).write_text("\n".join(missing),"utf-8")
        print(module,len(entries),"classes",len(missing),"original base entries absent")

manifest=json.loads((fixture/"multi-specimens.json").read_text())
fields=[]
seen=set()
for row in (fixture/"multi-cases.vec").read_text().splitlines():
    data=row.split("|")
    index=int(data[0])//9
    if index in seen:
        continue
    seen.add(index)
    profile=list(manifest["profiles"].values())[index]
    prefix=f"profile.{index}."
    values=dict(zip(("p","a","b","n","h","gx","gy"),data[2:9]))
    values.update(curveOID=f"1.2.860.3.15.2.1.2.1.{index+1}",
                  hashOID="1.2.860.3.15.2.3.2.1.1",
                  signatureOID=profile["pki"]["signature"]["oid"],
                  sBox=profile["hash"]["sbox_hex"],keyEncoding="LITTLE_ENDIAN_OCTET_STRING",
                  signatureEncoding="BIG_ENDIAN_S_R")
    fields.extend(prefix+key+"="+value for key,value in values.items())
assert len(seen)==4
(work/"synthetic-profiles.properties").write_text("# Synthetic test parameters only\nprofiles=4\n"+"\n".join(fields)+"\n","ascii")