# 让非 root 的 stat()/access() 对 /proc/vmstat_aux 返回 -ENOENT
#
# 落点（已核实，6.6.139）：
#   普通 proc 文件（proc_create 建的）用 generic.c 的 proc_file_inode_operations，
#   它原本没有 .getattr → stat 走 default 的 generic_fillattr，直接成功返回 0600。
#   generic.c 里那个 proc_getattr 是 **目录** (proc_dir_inode_operations) 用的，改它没用。
#
# 做法：给 proc_file_inode_operations 加 .getattr，非 root 且名字命中时抛 -ENOENT。
import pathlib, sys
T = chr(9)
p = pathlib.Path('fs/proc/generic.c')
s = p.read_text()
if 'AA_STAT_HIDE' in s:
    print('AA_STAT_HIDE already')
else:
    anchor = ('static const struct inode_operations proc_file_inode_operations = {' + chr(10)
              + T + '.setattr' + T + '= proc_notify_change,' + chr(10)
              + '};' + chr(10))
    func = ('/* AA_STAT_HIDE */' + chr(10)
            + 'static int proc_file_getattr(struct mnt_idmap *idmap,' + chr(10)
            + T + T + 'const struct path *path, struct kstat *stat,' + chr(10)
            + T + T + 'u32 request_mask, unsigned int query_flags)' + chr(10)
            + '{' + chr(10)
            + T + 'struct inode *inode = d_inode(path->dentry);' + chr(10)
            + T + 'struct proc_dir_entry *de = PDE(inode);' + chr(10)
            + chr(10)
            + T + 'if (de && !strcmp(de->name, "vmstat_aux") &&' + chr(10)
            + T + T + '!uid_eq(current_euid(), GLOBAL_ROOT_UID))' + chr(10)
            + T + T + 'return -ENOENT;' + chr(10)
            + chr(10)
            + T + 'generic_fillattr(&nop_mnt_idmap, request_mask, inode, stat);' + chr(10)
            + T + 'return 0;' + chr(10)
            + '}' + chr(10) + chr(10))
    repl = (func
            + 'static const struct inode_operations proc_file_inode_operations = {' + chr(10)
            + T + '.setattr' + T + '= proc_notify_change,' + chr(10)
            + T + '.getattr' + T + '= proc_file_getattr,' + chr(10)
            + '};' + chr(10))
    if anchor in s:
        p.write_text(s.replace(anchor, repl, 1))
        print('AA_STAT_HIDE applied (proc_file_inode_operations)')
    else:
        print('AA_STAT_HIDE anchor NOT found'); sys.exit(1)
