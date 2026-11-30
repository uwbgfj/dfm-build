# 让 open("/proc/vmstat_aux") 对非 root 返回 -ENOENT
#
# 已有两层：readdir 隐藏（hide_proc.py）+ stat 返回 ENOENT（stat_enoent.py）。
# 但 open 还是走 proc_reg_open，非 root 会拿到 -EACCES —— 检测方据此能判断
# "文件存在但没权限"，等于暴露。补上这一层，cat/open 也是 ENOENT。
#
# 用正则匹配函数头而不是死锚点整行：即使函数体第一行随版本变化也能命中；
# 插入语句直接用 PDE(inode)，不依赖局部变量名。
import pathlib, re, sys

p = pathlib.Path('fs/proc/inode.c')
s = p.read_text()

if 'AA_PROC_OPEN_HIDE' in s:
    print('AA_PROC_OPEN_HIDE already')
    sys.exit(0)

pat = re.compile(r'static int proc_reg_open\(struct inode \*inode, struct file \*file\)\s*\{')
m = pat.search(s)
if not m:
    print('AA_PROC_OPEN_HIDE anchor NOT found'); sys.exit(1)

T = chr(9)
inject = (chr(10)
          + T + '/* AA_PROC_OPEN_HIDE */' + chr(10)
          + T + 'if (!uid_eq(current_euid(), GLOBAL_ROOT_UID) && PDE(inode) &&' + chr(10)
          + T + T + 'PDE(inode)->name && !strcmp(PDE(inode)->name, "vmstat_aux"))' + chr(10)
          + T + T + 'return -ENOENT;' + chr(10))

s = s[:m.end()] + inject + s[m.end():]
p.write_text(s)
print('AA_PROC_OPEN_HIDE applied (proc_reg_open)')
