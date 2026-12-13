import sys,re
sys.path.insert(0,'.deps')
from skoolkit.simulator import Simulator
from pathlib import Path
root=Path('disasm/333')
out=root/'engines'
out.mkdir(exist_ok=True)
w=lambda b,i:int.from_bytes(b[i:i+2],'little')
from skoolkit.traceutils import disassemble
reports=[]
results=[]
for bank,n in [(4,j) for j in range(1,14)]+[(6,1),(6,2)]:
 x=(root/f'packed{bank}.bin').read_bytes().ljust(16384,b'\0')
 p=w(x,2*n);size=w(x,p-49152+2)
 m=[0]*49152+list(x)
 s=Simulator(m,{'HL':p,'DE':40960,'SP':32768,'PC':49152})
 for i in range(200000):
  if s.registers[24]==0:break
  s.opcodes[m[s.registers[24]]]()
 assert i<199999
 y=bytes(m[40960:40960+size])
 name=f'b{bank}_{n:02}'
 tables=[]
 for j in range(len(y)-24):
  if 500<w(y,j)<5000 and all(0.935<w(y,j+k+2)/w(y,j+k)<0.953 for k in range(0,22,2)):
   if not tables or j>tables[-1]+23:tables.append(j)
 (out/(name+'.bin')).write_bytes(y)
 mem=[0]*49152+list(y)+[0]*(16384-size)
 with (out/(name+'.lst')).open('w') as stream:
  a=49152
  while a<49152+size:
   op,length=disassemble(mem,a)
   if a+length>49152+size:op='DEFB '+str(mem[a]);length=1
   stream.write(f'{a:04X} {bytes(mem[a:a+length]).hex():<10} {op}\n')
   a+=length
 assert bytes.fromhex(''.join(l.split()[1] for l in (out/(name+'.lst')).read_text().splitlines()))==y
 reports.append(f'{name}\t{p:04X}\t{w(x,p-49152+4)}\t{size}\t{y[:10].hex()}\t'+','.join(f'{49152+j:04X}' for j in tables))
 if n in (3,12):
  m=[0]*65536;m[49152:49152+size]=y
  base=w(y,1)
  header=bytearray(256);header[:13]=b'ProTracker 3.';header[13]=ord('5');header[100]=6;header[101]=1;header[103]=203;header[202]=255
  header[107:109]=(220).to_bytes(2,'little')
  header[169:171]=(226).to_bytes(2,'little')
  header[203:209]=bytes([210,0,210,0,210,0])
  header[210:215]=bytes([0xd1,0xcf,0x60,0,0])
  header[220:229]=bytes([0,1,0,15,0,0,0,1,0])
  m[base:base+256]=header
  s=Simulator(m,{'PC':49152,'SP':32768})
  for i in range(50000):
   if s.registers[24]<49152:break
   s.opcodes[m[s.registers[24]]]()
  print('init',i,hex(s.registers[24]))
  for j in range(49152,65344):
   if 500<w(m,j)<5000 and all(0.93<w(m,j+k+2)/w(m,j+k)<0.955 for k in range(0,22,2)):
    print(hex(j),[w(m,j+k) for k in range(0,24,2)]);break
  for j in range(49152,65280):
   if m[j:j+16]==[0]*16 and m[j+240:j+256]==list(range(16)):print('vol',hex(j),m[j+128:j+144])
  assert s.registers[24]==0
  vt=0xca21 if n==3 else 0xc6ae
  nt=vt+256
  volume=bytes(m[vt:nt])
  periods=[w(m,nt+2*k) for k in range(96)]
  assert volume[:16]==bytes(16) and volume[-16:]==bytes(range(16))
  assert all(a>b for a,b in zip(periods,periods[1:]))
  assert 49152+size==nt+192 or n==12
  (out/(name+'_volume.tsv')).write_text('\n'.join('\t'.join(map(str,volume[k:k+16])) for k in range(0,256,16)))
  (out/(name+'_notes.tsv')).write_text('\n'.join(f'{k}\t{v}' for k,v in enumerate(periods)))
  (out/'test.pt3').write_bytes(header)
  class Ports:
   def write_port(self,r,p,v,*args):events.append((p,v))
  events=[];s.set_tracer(Ports())
  s.registers[24]=0xc005
  for step in range(20000):
   if s.registers[24]<49152:break
   s.opcodes[m[s.registers[24]]]()
  assert s.registers[24]==0 and events[1][1]+256*events[3][1]==periods[16]
  (out/(name+'_ports.tsv')).write_text('port_hex\tvalue_decimal\n'+ '\n'.join(f'{p:04X}\t{v}' for p,v in events))
  results.append((volume,periods,events))
  events=[]
  s.registers[24]=0xc008
  for step in range(20000):
   if s.registers[24]<49152:break
   s.opcodes[m[s.registers[24]]]()
  print('mute',name,s.registers[24],events[16:22])
  assert s.registers[24]==0 and [v for p,v in events[16:22] if p==0xbefd]==[0,0,0]
  (out/(name+'_mute.tsv')).write_text('port_hex\tvalue_decimal\n'+'\n'.join(f'{p:04X}\t{v}' for p,v in events))
assert results[0]==results[1]
(out/'index.tsv').write_text('block\taddress\tpacked\tunpacked\tfirst_bytes\tpossible_octaves\n'+'\n'.join(reports))
print('Verified 15 listings and two matching PT3 tests')
