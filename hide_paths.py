# 让非 root 的 stat()/access() 对两个目标返回 -ENOENT：
#   /system/bin/su   ino=86804026 dev=64768  (dm-0 /system)
#   /data/adb        ino=433      dev=64822  (/data)
# 依据 (ino, s_dev) 组合，唯一且重启不变；系统更新/分区重建后需重新取值。
# 落点：fs/stat.c:vfs_getattr_nosec（stat/lstat/statx）与 fs/open.c:do_faccessat（access/access2）
import pathlib, sys
T = chr(9)
HELPER = ('/* HIDE_INO */' + chr(10)
          + 'static inline bool zs_ino_hidden(const struct inode *i)' + chr(10)
          + '{' + chr(10)
          + T + 'unsigned int d;' + chr(10)
          + chr(10)
          + T + 'if (!i || uid_eq(current_euid(), GLOBAL_ROOT_UID))' + chr(10)
          + T + T + 'return false;' + chr(10)
          + T + 'd = (unsigned int)i->i_sb->s_dev;' + chr(10)
          + T + 'return (i->i_ino == 86804026ULL && d == 64768u) ||' + chr(10)
          + T + T + ' (i->i_ino == 433ULL && d == 64822u);' + chr(10)
          + '}' + chr(10) + chr(10))

ok = True

# --- fs/stat.c ---
p = pathlib.Path('fs/stat.c')
s = p.read_text()
if 'HIDE_INO_STAT' in s:
    print('fs/stat.c already')
else:
    anchor = 'int vfs_getattr_nosec(const struct path *path, struct kstat *stat,'
    if anchor not in s:
        print('fs/stat.c anchor NOT found'); ok = False
    else:
        s = s.replace(anchor, HELPER + anchor, 1)
        body_anchor = (T + 'struct inode *inode = d_backing_inode(path->dentry);' + chr(10)
                       + chr(10) + T + 'memset(stat, 0, sizeof(*stat));')
        body_repl = (T + 'struct inode *inode = d_backing_inode(path->dentry);' + chr(10)
                     + chr(10)
                     + T + '/* HIDE_INO_STAT */' + chr(10)
                     + T + 'if (zs_ino_hidden(inode))' + chr(10)
                     + T + T + 'return -ENOENT;' + chr(10)
                     + chr(10) + T + 'memset(stat, 0, sizeof(*stat));')
        if body_anchor not in s:
            print('fs/stat.c 函数体 anchor NOT found'); ok = False
        else:
            s = s.replace(body_anchor, body_repl, 1)
            p.write_text(s)
            print('fs/stat.c HIDE_INO_STAT applied')

# --- fs/open.c ---
p = pathlib.Path('fs/open.c')
s = p.read_text()
if 'HIDE_INO_ACCESS' in s:
    print('fs/open.c already')
else:
    anchor = 'static long do_faccessat(int dfd, const char __user *filename, int mode, int flags)'
    if anchor not in s:
        print('fs/open.c anchor NOT found'); ok = False
    else:
        s = s.replace(anchor, HELPER + anchor, 1)
        body_anchor = (T + 'inode = d_backing_inode(path.dentry);' + chr(10)
                       + chr(10) + T + 'if ((mode & MAY_EXEC) && S_ISREG(inode->i_mode)) {')
        body_repl = (T + 'inode = d_backing_inode(path.dentry);' + chr(10)
                     + chr(10)
                     + T + '/* HIDE_INO_ACCESS */' + chr(10)
                     + T + 'if (zs_ino_hidden(inode)) {' + chr(10)
                     + T + T + 'res = -ENOENT;' + chr(10)
                     + T + T + 'goto out_path_release;' + chr(10)
                     + T + '}' + chr(10)
                     + chr(10) + T + 'if ((mode & MAY_EXEC) && S_ISREG(inode->i_mode)) {')
        if body_anchor not in s:
            print('fs/open.c 函数体 anchor NOT found'); ok = False
        else:
            s = s.replace(body_anchor, body_repl, 1)
            p.write_text(s)
            print('fs/open.c HIDE_INO_ACCESS applied')

if not ok:
    sys.exit(1)
