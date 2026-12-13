import glob,zipfile,sys
sys.path.insert(0,'.deps')
def word(b,i):return int.from_bytes(b[i:i+2],'little')
from skoolkit.simulator import Simulator
from skoolkit.pagingtracer import Memory
from pathlib import Path
from types import SimpleNamespace as NS
from skoolkit.disassembler import Disassembler
from skoolkit.z80 import Assembler
import re,hashlib
asm=Assembler()
cfg=NS(asm_hex=True,asm_lower=False,handle_rst=False,wrap=False,opcodes='ALL',defb_size=8,defm_size=8,defw_size=1,imaker=lambda a,o,x:NS(op=o,x=bytes(x)))
def emit(name,start,data,seeds):
 data=bytes(data)
 (out/(name+'.bin')).write_bytes(data)
 end=start+len(data)
 d=Disassembler([0]*start+list(data)+[0]*(65536-end),cfg)
 code={};todo=list(seeds);used=set()
 while todo:
  a=todo.pop()
  while start<=a<end and a not in used:
   t=d.disassemble(a,a+1,'h')[0]
   nxt=a+len(t.x)
   if nxt>end or used.intersection(range(a,nxt)):break
   used.update(range(a,nxt));code[a]=t
   if t.op.startswith(('JP ','JR ','CALL ','DJNZ ')) and '$' in t.op:
    dest=int(t.op.split('$')[-1],16)
    todo.insert(0,dest)
    refs.write(f'{name}\t{a:04X}\t{dest:04X}\t{t.op}\n')
   if t.op in ('RET','RETI','RETN') or t.op.startswith(('JP $','JR $','JP (')):break
   a=nxt
 lines=[f'    ORG ${start:04X}'];a=start;rebuilt=bytearray()
 while a<end:
  op=''
  if a in code:
   t=code[a];x=t.x;op=t.op
   if bytes(asm.assemble(op,a))!=x:op=''
  else:
   n=1
   while n<12 and a+n<end and a+n not in code:n+=1
   x=data[a-start:a-start+n]
  if not op:op='DEFB '+','.join(f'${v:02X}' for v in x)
  rebuilt.extend(asm.assemble(op,a))
  lines.append(f'    {op:<24} ; {a:04X} {x.hex().upper()}')
  a+=len(x)
 assert rebuilt==data
 (out/(name+'.asm')).write_text('\n'.join(lines)+'\n')
 log.write(f'{name}\t{start:04X}\t{len(data)}\t{len(code)}\t{hashlib.sha256(data).hexdigest()}\n')
 with (out/(name+'.lst')).open('w') as stream:
  a=start
  while a<end:
   t=d.disassemble(a,a+1,'h')[0]
   if a+len(t.x)>end:t.x=data[a-start:];t.op='DEFB '+','.join(map(str,t.x))
   stream.write(f'{a:04X} {t.x.hex():<10} {t.op}\n')
   a+=len(t.x)
class Trace:
 def read_port(self,r,p,*args):return 254 if p==0xf7fe and 0xc010<=r[24]<=0xc015 else 255
 def write_port(self,r,p,v,*args):
  if p==32765:
   m.out7ffd(v)
for f in sorted(glob.glob('WildPlayerV*.zip')):
 z=zipfile.ZipFile(f); b=z.read(z.namelist()[0])
 ver=f[13:16]; banks=[[0]*16384 for _ in range(8)]
 if 'tap' in f:
  blocks=[];j=0
  while j<len(b):
   n=word(b,j);blocks.append(b[j+3:j+n+1]);j+=n+2
  loader=blocks[3]; chunks=blocks[4:]
 else:
  k=64 if '333' in f else 0
  p=(16*b[k+15]+b[k+14])*256
  loader=b[p:p+256];chunks=[];p+=256
  for n in ([64,64,8,10,30] if k else [102]):
   chunks.append(b[p:p+n*256]);p+=n*256
 old='100' in f
 layout=[(2,32768)] if old else [(0,49152),(4,49152),(7,55296),(6,49152),(1,57344)]
 if old:banks[2][:]=chunks[0][:16384];banks[0][:len(chunks[0])-16384]=chunks[0][16384:]
 else:
  for (pg,a),x in zip(layout,chunks):banks[pg][a-49152:a-49152+len(x)]=x
  banks[5][6912:6976]=loader[24:88] if 'tap' in f else loader[48:112]
 out=Path('disasm')/ver;out.mkdir(parents=True,exist_ok=True)
 log=(out/'manifest.tsv').open('w');log.write('segment\torg\tbytes\tdecoded\tsha256\n')
 refs=(out/'branches.tsv').open('w');refs.write('segment\tfrom\tto\top\n')
 entry=0x6000 if ver=='330' else 0x5d53
 emit('loader',entry if ver=='330' else entry-24,loader,[entry])
 for (pg,a),x in zip(layout,chunks):
  emit('packed'+str(pg),a,x,[0xb100] if old else [0xe000] if pg==1 else [])
 if old:banks[0][0x3fd0:]=loader[48:96]
 from skoolkit.traceutils import disassemble
 trace=(out/'execution.tsv').open('w')
 trace.write('step\tbank\tpc\tbytes\top\n')
 seen=set()
 hits=[{} for _ in banks]
 m=Memory(banks,16 if old else 17)
 s=Simulator(m,{'PC':0xb100 if old else 0xe000,'SP':0x5fee});s.set_tracer(Trace())
 r=s.registers
 for i in range(1100000):
  pc=r[24]
  if pc<16384:break
  page=5 if pc<32768 else 2 if pc<49152 else m.o7ffd%8
  key=(page,pc,m[pc])
  if key not in seen:
   seen.add(key)
   op,size=disassemble(m,pc)
   raw=bytes(m[(pc+j)&65535] for j in range(size))
   trace.write(f'{i}\t{page}\t{pc:04X}\t{raw.hex()}\t{op}\n')
   hits[page][pc]=raw
  if not old and pc==24576 and i>700000 and 'snapshot' not in seen:
   seen.add('snapshot')
   emit('main',16384,banks[5]+banks[2],[24576])
   emit('menu',49152,banks[1],[49152])
  if m[pc]==118:r[24]+=1;continue
  s.opcodes[m[pc]]()
 print(ver,i,hex(r[24]),bytes(m[j] for j in range(pc,min(pc+10,65536))).hex())
 for pg,x in enumerate(banks):
  a={5:16384,2:32768}.get(pg,49152)
  emit('ram'+str(pg),a,x,[addr for addr,v in hits[pg].items() if addr>=a and bytes(x[addr-a:addr-a+len(v)])==v])
 trace.close();log.close();refs.close()
