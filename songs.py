import sys,glob,zipfile
from pathlib import Path
sys.path.insert(0,'.deps')
from skoolkit.simulator import Simulator
root=Path('disasm/333')
out=root/'engines'
w=lambda b,i:int.from_bytes(b[i:i+2],'little')
z=zipfile.ZipFile(glob.glob('WildPlayerV0.333*zip')[0]);disk=z.read(z.namelist()[0])
def song(idx):
 d=disk[idx*16:idx*16+16];p=(16*d[15]+d[14])*256
 raw=disk[p:p+w(d,11)]
 if raw[:3]!=b'hr2':return raw
 m=[0]*65536
 m[0xff00:]=(root/'ram0.bin').read_bytes()[2048:2304]
 m[40960:40960+len(raw)]=raw
 s=Simulator(m,{'HL':40960,'DE':40960,'SP':32768,'PC':0xff00})
 for i in range(500000):
  if s.registers[24]==0:break
  s.opcodes[m[s.registers[24]]]()
 assert s.registers[24]==0
 return bytes(m[40960:40960+w(raw,4)])
songs=root/'songs';songs.mkdir(exist_ok=True)
rows=[]
for idx in range(disk[2276]):
 d=disk[16*idx:16*idx+16]
 if d[8]!=112:continue
 data=song(idx)
 (songs/f'{idx:02}.bin').write_bytes(data)
 label=''.join(chr(c) if 32<=c<127 else '.' for c in data[:78])
 rows.append(f'{idx:02}\t{d[:8].decode("cp866").strip()}\t{len(data)}\t{label}')
(songs/'index.tsv').write_text('\n'.join(rows),encoding='utf8')
print(len(rows))
