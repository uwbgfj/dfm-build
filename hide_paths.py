# 让非 root 的 stat()/access() 对两个目标返回 -ENOENT：
#   /system/bin/su   (隐藏 root 痕迹)
#   /data/adb        (隐藏 KernelSU/SUSFS 目录)
#
# 落点：fs/stat.c:vfs_getattr_nosec（stat/lstat/statx）与 fs/open.c:do_faccessat（access/access2）
#
# 为什么按路径名而不是 (ino, s_dev)：
#   实测刷不同内核后 dm 设备的 major 会从 253 变成 254（s_dev 64768→65024、
#   64822→65078），按 inode 编号写死的判断会静默失效。路径名不随挂载顺序变化。
import pathlib, sys
T = chr(9)
HELPER = ('/* HIDE_PATH */' + chr(10)
          + 'static inline bool zs_name_eq(const struct dentry *d, const char *s)' + chr(10)
          + '{' + chr(10)
          + T + 'const unsigned char *n;' + chr(10)
          + T + 'unsigned int i;' + chr(10)
          + chr(10)
          + T + 'if (!d || !d->d_name.name)' + chr(10)
          + T + T + 'return false;' + chr(10)
          + T + 'n = d->d_name.name;' + chr(10)
          + T + 'for (i = 0; s[i]; i++)' + chr(10)
          + T + T + 'if (n[i] != (unsigned char)s[i])' + chr(10)
          + T + T + T + 'return false;' + chr(10)
          + T + 'return n[i] == 0;' + chr(10)
          + '}' + chr(10) + chr(10)
          + 'static inline bool zs_path_hidden(const struct path *path)' + chr(10)
          + '{' + chr(10)
          + T + 'struct dentry *d;' + chr(10)
          + T + 'unsigned int l;' + chr(10)
          + chr(10)
          + T + 'if (!path)' + chr(10)
          + T + T + 'return false;' + chr(10)
          + T + 'if (uid_eq(current_euid(), GLOBAL_ROOT_UID))' + chr(10)
          + T + T + 'return false;' + chr(10)
          + chr(10)
          + T + 'd = path->dentry;' + chr(10)
          + T + 'if (!d || !d->d_name.name)' + chr(10)
          + T + T + 'return false;' + chr(10)
          + chr(10)
          + T + '/* 名字长度粗筛，避免每次 stat 都做三次 strcmp */' + chr(10)
          + T + 'l = d->d_name.len;' + chr(10)
          + T + 'if (l != 2 && l != 3)' + chr(10)
          + T + T + 'return false;' + chr(10)
          + chr(10)
          + T + '/* /system/bin/su */' + chr(10)
          + T + 'if (l == 2 && zs_name_eq(d, "su") && zs_name_eq(d->d_parent, "bin") &&' + chr(10)
          + T + T + 'zs_name_eq(d->d_parent->d_parent, "system"))' + chr(10)
          + T + T + 'return true;' + chr(10)
          + chr(10)
          + T + '/* /data/adb */' + chr(10)
          + T + 'if (l == 3 && zs_name_eq(d, "adb") && zs_name_eq(d->d_parent, "data"))' + chr(10)
          + T + T + 'return true;' + chr(10)
          + chr(10)
          + T + 'return false;' + chr(10)
          + '}' + chr(10) + chr(10))

ok = True

# --- fs/stat.c ---
p = pathlib.Path('fs/stat.c')
s = p.read_text()
if 'HIDE_PATH_STAT' in s:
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
                     + T + '/* HIDE_PATH_STAT */' + chr(10)
                     + T + 'if (zs_path_hidden(path))' + chr(10)
                     + T + T + 'return -ENOENT;' + chr(10)
                     + chr(10) + T + 'memset(stat, 0, sizeof(*stat));')
        if body_anchor not in s:
            print('fs/stat.c 函数体 anchor NOT found'); ok = False
        else:
            s = s.replace(body_anchor, body_repl, 1)
            p.write_text(s)
            print('fs/stat.c HIDE_PATH_STAT applied')

# --- fs/open.c ---
p = pathlib.Path('fs/open.c')
s = p.read_text()
if 'HIDE_PATH_ACCESS' in s:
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
                     + T + '/* HIDE_PATH_ACCESS */' + chr(10)
                     + T + 'if (zs_path_hidden(&path)) {' + chr(10)
                     + T + T + 'res = -ENOENT;' + chr(10)
                     + T + T + 'goto out_path_release;' + chr(10)
                     + T + '}' + chr(10)
                     + chr(10) + T + 'if ((mode & MAY_EXEC) && S_ISREG(inode->i_mode)) {')
        if body_anchor not in s:
            print('fs/open.c 函数体 anchor NOT found'); ok = False
        else:
            s = s.replace(body_anchor, body_repl, 1)
            p.write_text(s)
            print('fs/open.c HIDE_PATH_ACCESS applied')

if not ok:
    sys.exit(1)
