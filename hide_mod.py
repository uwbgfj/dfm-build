import pathlib
p = pathlib.Path('kernel/module/procfs.c')
s = p.read_text()
if 'AA_HIDE_MOD' in s:
    print('AA_HIDE_MOD already')
else:
    helper = '''/* AA_HIDE_MOD: 对非特权进程隐藏指定模块 */
static bool aa_hide_this(struct module *mod)
{
	return mod && !strncmp(mod->name, "task_stat", 9) && !capable(CAP_SYS_ADMIN);
}

'''
    s = s.replace('static void *m_start(struct seq_file *m, loff_t *pos)',
                  helper + 'static void *m_start(struct seq_file *m, loff_t *pos)')

    old_start = '''	mutex_lock(&module_mutex);
	return seq_list_start(&modules, *pos);'''
    new_start = '''	mutex_lock(&module_mutex);
	{
		struct list_head *p = seq_list_start(&modules, *pos);
		while (p) {
			struct module *m = list_entry(p, struct module, list);
			if (!aa_hide_this(m))
				return m;
			p = seq_list_next(p, &modules, pos);
		}
		return NULL;
	}'''
    s = s.replace(old_start, new_start)

    old_next = '''	return seq_list_next(p, &modules, pos);'''
    new_next = '''	{
		struct list_head *q = seq_list_next(p, &modules, pos);
		while (q) {
			struct module *m = list_entry(q, struct module, list);
			if (!aa_hide_this(m))
				return m;
			q = seq_list_next(q, &modules, pos);
		}
		return NULL;
	}'''
    s = s.replace(old_next, new_next)

    if '#include <linux/capability.h>' not in s:
        s = s.replace('#include <linux/module.h>', '#include <linux/module.h>\n#include <linux/capability.h>')
    p.write_text(s)
    print('AA_HIDE_MOD applied v2')
