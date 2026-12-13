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
for idx in (66,67):
 data=(root/f'songs/{idx}.bin').read_bytes()
 n=int.from_bytes(data[-12:-10],'little')
 k=int.from_bytes(data[-6:-4],'little')
 print(idx,n,k,len(data),data[n:n+30],flush=True)
 assert n+k+16==len(data)
 b,e=play(12,data[n:n+k],40000)
 a,_=play(3,data[n:n+k],len(b))
 assert len(b)<40000
 diff=[(i,j,x[j]^y[j]) for i,(x,y) in enumerate(zip(a,b)) for j in range(14) if x[j]!=y[j]]
 print(len(b),e,len(diff),set((j,d) for i,j,d in diff),flush=True)
 (root/'songs'/f'{idx}_second.json').write_text(json.dumps(b))
