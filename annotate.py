from pathlib import Path
import sys
sys.path.insert(0,'.deps')
from skoolkit.traceutils import disassemble
from skoolkit.z80 import Assembler
asm=Assembler()
out=Path('disasm/333/engines')
y=(out/'b4_12.bin').read_bytes()
mem=[0]*49152+list(y)+[0]*16384
notes={
0xc000:'初始化。HL 指向紧邻工作区的音乐数据',
0xc005:'播放一帧',0xc008:'静音',0xc00a:'状态字。位 7 标记到达曲尾，位 0 控制循环',
0xc00b:'当前位置指针',0xc00d:'引擎签名',0xc022:'曲尾处理',0xc033:'静音处理',
0xc03f:'读取文件头并初始化工作区',0xc1f4:'DE 同时保存两个区间步长',
0xc1f7:'BC 指向当前通道的命令流',0xc20b:'加 $60 后产生进位时，原命令为 $50 到 $AF',
0xc218:'特殊效果编号 0 到 15，A 此时为 $F0 加编号',
0xc21a:'$A268 + $20E0 + 2 × 编号 = $C348 + 2 × 编号',
0xc221:'将处理地址压栈，继续读命令，稍后由 RET 逆序执行',
0xc229:'关闭通道',0xc22f:'保存音符索引并开启通道',
0xc237:'把当前 SP 写进 $C245 的立即数',0xc23f:'六次 PUSH 清零 12 字节通道状态',
0xc245:'恢复栈指针',0xc24e:'返回调用者或执行栈上待处理的效果',
0xc24f:'效果 2，向目标音高滑动',0xc2ba:'效果 1，连续滑音',
0xc2d7:'效果 3，设置采样位置',0xc2dd:'效果 4，设置装饰音位置',
0xc2e3:'效果 5，设置通断时间',0xc2fb:'效果 8，包络滑动',
0xc30d:'效果 9，更新速度立即数',0xc32e:'空处理，直接返回',
0xc348:'16 个效果处理入口，小端序',0xc4b9:'帧处理开始',
0xc4e3:'遇到位置表结束字节 $FF',0xc4fb:'保存 SP 后借用栈读取三个通道的偏移',
0xc50e:'恢复 SP',0xc5b1:'从 $C6AE 读取 AY 寄存器缓冲区，与音量表首行重叠',
0xc5b7:'写出一个寄存器值',0xc5c3:'若寄存器 13 的值为负，跳过包络形状写入',
0xc5c8:'尾部数据，包含初始化使用的表'}
lines=['    ORG $C000'];a=49152
while a<49152+len(y):
 if a in notes:lines.append('\n; '+notes[a])
 op,n=disassemble(mem,a)
 if 0xc348<=a<0xc368:
  n=2;op=f'DEFW ${mem[a]+256*mem[a+1]:04X}'
 elif 0xc00a<=a<0xc022 or a>=0xc5c8:
  n=min(8,min(k for k in [*notes,49152+len(y)] if k>a)-a)
  op='DEFB '+','.join(f'${v:02X}' for v in mem[a:a+n])
 if list(asm.assemble(op,a))!=mem[a:a+n]:
  op='DEFB '+','.join(f'${v:02X}' for v in mem[a:a+n])
 lines.append(f'    {op:<26} ; {a:04X} {bytes(mem[a:a+n]).hex()}')
 a+=n
f=out/'VTII.asm'
f.write_text('\n'.join(lines),encoding='utf8')
rebuilt=bytearray()
for line in f.read_text(encoding='utf8').splitlines()[1:]:
 op=line.split(';')[0].strip()
 if op:rebuilt.extend(asm.assemble(op,49152+len(rebuilt)))
assert rebuilt==y
print(len(y),[hex(k) for k in notes if f'; {k:04X} ' not in f.read_text(encoding='utf8')])
