# Wild Player · Z80 反汇编研究

研究 Budder/MGN 的 ZX Spectrum 音乐播放器 Wild Player，覆盖 0.100、0.330 和 0.333。重点分析 0.333 的覆盖加载、播放引擎与 AY 寄存器输出。非官方研究项目。

## 主要发现

第 4 和第 6 内存页共存放 15 个压缩块。播放器把所选块解压到 $A000，切页后再复制到 $C000。两个可以独立运行的 PT3 引擎分别占 3,041 和 1,617 字节。小引擎用 16 项地址表分派效果，把处理地址压栈，读完命令后通过 RET 逆序执行。

[启动与内存布局](disasm/README.md) · [播放引擎分析](disasm/333/engines/README.md) · [7 个主模块的逐帧对比](disasm/333/songs/loops.tsv)

## 复现

使用 Python 3.12，在项目根目录放入自行取得的三个原始压缩包。文件名和包内结构需与脚本匹配。

- WildPlayerV0.100.trd.zip
- WildPlayerV0.330.tap.zip
- WildPlayerV0.333.trd.zip

在项目根目录依次执行以下命令。使用虚拟环境时可先激活环境。

~~~sh
python -m pip install -r requirements.txt
python disassemble.py
python unpack_engines.py
python annotate.py
python songs.py
python loops.py
python second.py
python preview.py
~~~

生成的中文注释汇编位于 disasm/333/engines/VTII.asm，试听位于 disasm/333/songs/57_preview.wav。compare.py 可单独运行短片段对比。loops.py 会更新已跟踪的主模块对比表。

本库提供研究脚本与实验记录。原始程序、解压后的引擎、汇编清单、音乐和音频由用户在本地生成。模拟器测试未覆盖实机时序、完整外设或双音源同步。原作品权利归各自权利人所有。
