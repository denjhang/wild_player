from pathlib import Path
import json,wave,array
root=Path('disasm/333/songs')
frames=json.loads((root/'57_12_loop.json').read_text())
rate=44100
tick=1773400/rate
levels=[0]+[2**((i-15)/2) for i in range(1,16)]
phase=[0.0]*3
noise=env=0
rng=1
shape=0
dc=0
audio=array.array('h')
for r in frames[:1500]:
 periods=[tick/(16*max(1,r[j]+256*(r[j+1]&15))) for j in (0,2,4)]
 dn=tick/(16*max(1,r[6]&31))
 de=tick/(16*max(1,r[11]+256*r[12]))
 if r[13]>=0:shape=r[13]&15;env=0
 for _ in range(rate//50):
  noise+=dn
  while noise>=1:
   noise-=1
   rng=(rng>>1)|(((rng^(rng>>3))&1)<<16)
  env+=de
  cycle=int(env)//16
  level=int(env)%16
  attack=bool(shape&4)
  if cycle and not shape&8:level=0
  elif cycle and shape&1:level=15 if attack^bool(shape&2) else 0
  elif not (attack^bool(shape&2 and cycle%2)):level=15-level
  val=0
  for ch in range(3):
   phase[ch]=(phase[ch]+periods[ch])%1
   if (r[7]&(1<<ch) or phase[ch]<.5) and (r[7]&(8<<ch) or rng&1):
    vol=r[8+ch]
    val+=levels[level if vol&16 else vol&15]
  dc+=0.002*(val-dc)
  audio.append(int((val-dc)*9800))
with wave.open(str(root/'57_preview.wav'),'wb') as wav:
 wav.setparams((1,2,rate,0,'NONE','NONE'))
 wav.writeframes(audio.tobytes())
assert max(audio)>1000 and min(audio)<-1000
print(len(audio)/rate,min(audio),max(audio))
