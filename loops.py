from pathlib import Path
import sys,json
sys.path.insert(0,'.deps')
from skoolkit.simulator import Simulator
root=Path('disasm/333')
out=root/'engines'
class Ports:
 def write_port(self,r,p,v,*args):
  if p==65533:self.reg=v
  elif p in (0xbefd,0xbffd):self.frame[self.reg]=v
def play(n,data,count):
 y=(out/f'b4_{n:02}.bin').read_bytes()
 m=[0]*65536;m[49152:49152+len(y)]=y
 base=int.from_bytes(y[1:3],'little')
 assert base+len(data)<=65536
 m[base:base+len(data)]=data
 s=Simulator(m,{'SP':32768})
 t=Ports();s.set_tracer(t);r=s.registers
 frames=[];effects={}
 for f in range(-1,count):
  r[24]=49152 if f<0 else 49157
  r[12]=32768
  t.frame={}
  for i in range(30000):
   pc=r[24]
   if pc==0:break
   assert 49152<=pc<base,(f,pc)
   if n==12 and pc==0xc4e3:return frames,effects
   if n==12 and pc==0xc21e:
    a=r[6]*256+r[7]
    assert 0xc348<=a<0xc368
    cmd=(a-0xc348)//2
    effects[cmd]=effects.get(cmd,0)+1
   s.opcodes[m[pc]]()
  assert r[24]==0
  if f>=0:frames.append([t.frame.get(j,-1) for j in range(14)])
 return frames,effects
report=['song\tframes\tdifferent_frames\tdifferent_registers\teffects_12\tfirst_difference']
for path in sorted((root/'songs').glob('*.bin')):
 data=path.read_bytes()
 if not data.startswith((b'ProTracker 3',b'Vortex Tracker')):continue
 b,e=play(12,data,40000)
 count=len(b)
 assert 0<count<40000
 a,_=play(3,data,count)
 assert all(all((x[j]==y[j]) or (j==6 and (x[j]^y[j])==128) for j in range(14)) for x,y in zip(a,b))
 diff=[i for i in range(count) if a[i]!=b[i]]
 regs=sorted({j for i in diff for j in range(14) if a[i][j]!=b[i][j]})
 first=(diff[0],a[diff[0]],b[diff[0]]) if diff else None
 report.append(f'{path.stem}\t{count}\t{len(diff)}\t{regs}\t{e}\t{first}')
 for n,frames in [(3,a),(12,b)]:
  (root/'songs'/f'{path.stem}_{n}_loop.json').write_text(json.dumps(frames))
 (root/'songs'/'loops.tsv').write_text('\n'.join(report))
 print(report[-1][:65],flush=True)
