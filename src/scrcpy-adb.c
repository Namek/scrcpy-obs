#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

#include "scrcpy-adb.h"

#include <obs-module.h>
#include <util/dstr.h>
#include <util/platform.h>

#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define SCRCPY_EXE_NAME "scrcpy.exe"
#else
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
#define SCRCPY_EXE_NAME "scrcpy"
#endif

char *get_bin_dir(void)
{
	const char *env = getenv("SCRCPY_OBS_BIN_DIR");
	if (env && *env)
		return bstrdup(env);

	char *mod_data = obs_module_file("bin");
	if (mod_data)
		return mod_data;
	return NULL;
}

char *path_join(const char *dir, const char *leaf)
{
	struct dstr p = {0};
	dstr_copy(&p, dir);
	size_t len = strlen(dir);
	if (len && dir[len - 1] != '/' && dir[len - 1] != '\\')
		dstr_cat(&p, "/");
	dstr_cat(&p, leaf);
	return p.array;
}

/* ADB resolution mirrors scrcpy: $ADB env → bundled bin → system PATH */
static char *get_adb_exe(void)
{
#ifdef _WIN32
	const char *adb_name = "adb.exe";
#else
	const char *adb_name = "adb";
#endif
	const char *env = getenv("ADB");
	if (env && *env && os_file_exists(env))
		return bstrdup(env);
	char *bin = get_bin_dir();
	if (bin) {
		char *p = path_join(bin, adb_name);
		bfree(bin);
		if (os_file_exists(p))
			return p;
		bfree(p);
	}
	return bstrdup(adb_name);
}

#ifdef _WIN32
static char *adb_devices_l(const char *adb_exe)
{
	struct dstr cmdline = {0};
	if (strchr(adb_exe, ' ')) {
		dstr_cat_ch(&cmdline, '"');
		dstr_cat(&cmdline, adb_exe);
		dstr_cat_ch(&cmdline, '"');
	} else {
		dstr_cat(&cmdline, adb_exe);
	}
	dstr_cat(&cmdline, " devices -l");

	SECURITY_ATTRIBUTES sa = {sizeof(sa), NULL, TRUE};
	HANDLE rd, wr;
	if (!CreatePipe(&rd, &wr, &sa, 0)) {
		dstr_free(&cmdline);
		return NULL;
	}
	SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

	int wlen = MultiByteToWideChar(CP_UTF8, 0, cmdline.array, -1, NULL, 0);
	wchar_t *wcmd = bmalloc((size_t)wlen * sizeof(wchar_t));
	MultiByteToWideChar(CP_UTF8, 0, cmdline.array, -1, wcmd, wlen);
	dstr_free(&cmdline);

	STARTUPINFOW si = {0};
	si.cb = sizeof(si);
	si.dwFlags = STARTF_USESTDHANDLES;
	si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
	si.hStdOutput = wr;
	si.hStdError = GetStdHandle(STD_ERROR_HANDLE);

	PROCESS_INFORMATION pi = {0};
	BOOL ok = CreateProcessW(NULL, wcmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
	bfree(wcmd);
	CloseHandle(wr);

	if (!ok) {
		CloseHandle(rd);
		return NULL;
	}

	struct dstr out = {0};
	char buf[1024];
	DWORD n;
	while (ReadFile(rd, buf, sizeof(buf) - 1, &n, NULL) && n > 0) {
		buf[n] = 0;
		dstr_cat(&out, buf);
	}
	CloseHandle(rd);
	WaitForSingleObject(pi.hProcess, 5000);
	CloseHandle(pi.hProcess);
	CloseHandle(pi.hThread);
	return out.array;
}
#else
static char *adb_devices_l(const char *adb_exe)
{
	struct dstr cmd = {0};
	dstr_printf(&cmd, "\"%s\" devices -l 2>/dev/null", adb_exe);
	FILE *f = popen(cmd.array, "r");
	dstr_free(&cmd);
	if (!f)
		return NULL;
	struct dstr out = {0};
	char buf[1024];
	while (fgets(buf, sizeof(buf), f))
		dstr_cat(&out, buf);
	pclose(f);
	return out.array;
}
#endif

void fill_device_list(obs_property_t *list)
{
	obs_property_list_clear(list);

	char *adb = get_adb_exe();
	char *output = adb_devices_l(adb);
	bfree(adb);

	if (!output || !*output)
		goto done;

	const char *p = output;
	while (*p) {
		const char *eol = p;
		while (*eol && *eol != '\n' && *eol != '\r')
			eol++;

		size_t line_len = (size_t)(eol - p);
		if (line_len > 0 && strncmp(p, "List of", 7) != 0) {
			/* first whitespace-delimited token = serial */
			const char *tok_end = p;
			while (tok_end < eol && *tok_end != ' ' && *tok_end != '\t')
				tok_end++;
			size_t serial_len = (size_t)(tok_end - p);

			if (serial_len > 0 && serial_len < 128) {
				char serial[128];
				memcpy(serial, p, serial_len);
				serial[serial_len] = 0;

				/* skip unusable devices */
				const char *rest = tok_end;
				while (rest < eol && (*rest == ' ' || *rest == '\t'))
					rest++;
				if (strncmp(rest, "offline", 7) == 0 || strncmp(rest, "unauthorized", 12) == 0 ||
				    strncmp(rest, "no permissions", 14) == 0) {
					p = eol;
					while (*p == '\n' || *p == '\r')
						p++;
					continue;
				}

				/* extract model: token */
				char model[128] = {0};
				const char *m = strstr(p, "model:");
				if (m && m < eol) {
					m += 6;
					size_t mlen = 0;
					while (m + mlen < eol && m[mlen] && m[mlen] != ' ' && m[mlen] != '\t')
						mlen++;
					if (mlen > 0 && mlen < sizeof(model)) {
						memcpy(model, m, mlen);
						model[mlen] = 0;
						for (size_t i = 0; i < mlen; i++)
							if (model[i] == '_')
								model[i] = ' ';
					}
				}

				struct dstr label = {0};
				if (model[0])
					dstr_printf(&label, "%s (%s)", model, serial);
				else
					dstr_copy(&label, serial);
				obs_property_list_add_string(list, label.array, serial);
				dstr_free(&label);
			}
		}

		p = eol;
		while (*p == '\n' || *p == '\r')
			p++;
	}

done:
	bfree(output);
}

char *first_adb_serial(void)
{
	char *adb = get_adb_exe();
	char *output = adb_devices_l(adb);
	bfree(adb);
	if (!output)
		return NULL;

	char *result = NULL;
	const char *p = output;
	while (*p && !result) {
		const char *eol = p;
		while (*eol && *eol != '\n' && *eol != '\r')
			eol++;

		size_t line_len = (size_t)(eol - p);
		if (line_len > 0 && strncmp(p, "List of", 7) != 0) {
			const char *tok_end = p;
			while (tok_end < eol && *tok_end != ' ' && *tok_end != '\t')
				tok_end++;
			size_t slen = (size_t)(tok_end - p);

			if (slen > 0 && slen < 128) {
				const char *rest = tok_end;
				while (rest < eol && (*rest == ' ' || *rest == '\t'))
					rest++;
				if (strncmp(rest, "offline", 7) != 0 && strncmp(rest, "unauthorized", 12) != 0 &&
				    strncmp(rest, "no permissions", 14) != 0) {
					char serial[128];
					memcpy(serial, p, slen);
					serial[slen] = 0;
					result = bstrdup(serial);
				}
			}
		}

		p = eol;
		while (*p == '\n' || *p == '\r')
			p++;
	}

	bfree(output);
	return result;
}

static char *get_scrcpy_exe(void)
{
	char *bin = get_bin_dir();
	if (!bin)
		return NULL;
	char *p = path_join(bin, SCRCPY_EXE_NAME);
	bfree(bin);
	if (os_file_exists(p))
		return p;
	bfree(p);
	return NULL;
}

#ifdef _WIN32
static void quote_win_arg(struct dstr *out, const char *arg)
{
	bool need_quote = (*arg == '\0') || strpbrk(arg, " \t\"") != NULL;
	if (!need_quote) {
		dstr_cat(out, arg);
		return;
	}
	dstr_cat_ch(out, '"');
	size_t backslashes = 0;
	for (const char *p = arg; *p; ++p) {
		if (*p == '\\') {
			backslashes++;
		} else if (*p == '"') {
			for (size_t i = 0; i < backslashes * 2 + 1; ++i)
				dstr_cat_ch(out, '\\');
			dstr_cat_ch(out, '"');
			backslashes = 0;
		} else {
			for (size_t i = 0; i < backslashes; ++i)
				dstr_cat_ch(out, '\\');
			dstr_cat_ch(out, *p);
			backslashes = 0;
		}
	}
	for (size_t i = 0; i < backslashes * 2; ++i)
		dstr_cat_ch(out, '\\');
	dstr_cat_ch(out, '"');
}

static char *scrcpy_list_cameras_out(const char *scrcpy_exe, const char *serial)
{
	struct dstr cmdline = {0};
	quote_win_arg(&cmdline, scrcpy_exe);
	dstr_cat(&cmdline, " --list-camera-sizes");
	if (serial && *serial) {
		struct dstr sarg = {0};
		dstr_printf(&sarg, "--serial=%s", serial);
		dstr_cat_ch(&cmdline, ' ');
		quote_win_arg(&cmdline, sarg.array);
		dstr_free(&sarg);
	}

	SECURITY_ATTRIBUTES sa = {sizeof(sa), NULL, TRUE};
	HANDLE rd, wr;
	if (!CreatePipe(&rd, &wr, &sa, 0)) {
		dstr_free(&cmdline);
		return NULL;
	}
	SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

	int wlen = MultiByteToWideChar(CP_UTF8, 0, cmdline.array, -1, NULL, 0);
	wchar_t *wcmd = bmalloc((size_t)wlen * sizeof(wchar_t));
	MultiByteToWideChar(CP_UTF8, 0, cmdline.array, -1, wcmd, wlen);
	dstr_free(&cmdline);

	STARTUPINFOW si = {0};
	si.cb = sizeof(si);
	si.dwFlags = STARTF_USESTDHANDLES;
	si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
	si.hStdOutput = wr;
	si.hStdError = wr;

	PROCESS_INFORMATION pi = {0};
	BOOL ok = CreateProcessW(NULL, wcmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
	bfree(wcmd);
	CloseHandle(wr);

	if (!ok) {
		CloseHandle(rd);
		return NULL;
	}

	struct dstr out = {0};
	char buf[1024];
	DWORD n;
	while (ReadFile(rd, buf, sizeof(buf) - 1, &n, NULL) && n > 0) {
		buf[n] = 0;
		dstr_cat(&out, buf);
	}
	CloseHandle(rd);
	WaitForSingleObject(pi.hProcess, 8000);
	CloseHandle(pi.hProcess);
	CloseHandle(pi.hThread);
	return out.array;
}
#else
static char *scrcpy_list_cameras_out(const char *scrcpy_exe, const char *serial)
{
	int fds[2];
	if (pipe(fds) != 0)
		return NULL;

	posix_spawn_file_actions_t actions;
	posix_spawn_file_actions_init(&actions);
	posix_spawn_file_actions_addclose(&actions, fds[0]);
	posix_spawn_file_actions_adddup2(&actions, fds[1], STDOUT_FILENO);
	posix_spawn_file_actions_adddup2(&actions, fds[1], STDERR_FILENO);
	posix_spawn_file_actions_addclose(&actions, fds[1]);

	struct dstr sarg = {0};
	char *argv[4];
	size_t n = 0;
	argv[n++] = (char *)scrcpy_exe;
	argv[n++] = "--list-camera-sizes";
	if (serial && *serial) {
		dstr_printf(&sarg, "--serial=%s", serial);
		argv[n++] = sarg.array;
	}
	argv[n] = NULL;

	pid_t pid = 0;
	int rc = posix_spawn(&pid, scrcpy_exe, &actions, NULL, argv, environ);
	posix_spawn_file_actions_destroy(&actions);
	dstr_free(&sarg);
	close(fds[1]);

	if (rc != 0) {
		close(fds[0]);
		return NULL;
	}

	struct dstr out = {0};
	char buf[1024];
	ssize_t r;
	while ((r = read(fds[0], buf, sizeof(buf) - 1)) > 0) {
		buf[r] = 0;
		dstr_cat(&out, buf);
	}
	close(fds[0]);
	waitpid(pid, NULL, 0);
	return out.array;
}
#endif

char *query_camera_info(const char *serial)
{
	char *scrcpy_exe = get_scrcpy_exe();
	if (!scrcpy_exe)
		return NULL;
	char *output = scrcpy_list_cameras_out(scrcpy_exe, serial);
	bfree(scrcpy_exe);
	return output;
}

void fill_camera_list_from_info(obs_property_t *list, const char *info)
{
	obs_property_list_clear(list);

	if (!info || !*info)
		return;

	static const char prefix[] = "--camera-id=";
	const size_t prefix_len = sizeof(prefix) - 1;

	const char *p = info;
	while (*p) {
		const char *eol = p;
		while (*eol && *eol != '\n' && *eol != '\r')
			eol++;

		const char *line = p;
		while (line < eol && (*line == ' ' || *line == '\t'))
			line++;

		if ((size_t)(eol - line) > prefix_len && strncmp(line, prefix, prefix_len) == 0) {
			const char *id_start = line + prefix_len;
			const char *id_end = id_start;
			while (id_end < eol && *id_end != ' ' && *id_end != '\t')
				id_end++;

			size_t id_len = (size_t)(id_end - id_start);
			if (id_len > 0 && id_len < 64) {
				char id[64];
				memcpy(id, id_start, id_len);
				id[id_len] = 0;

				const char *desc = id_end;
				while (desc < eol && (*desc == ' ' || *desc == '\t'))
					desc++;
				const char *desc_end = eol;
				while (desc_end > desc && (desc_end[-1] == ' ' || desc_end[-1] == '\t'))
					desc_end--;

				struct dstr label = {0};
				if (desc < desc_end)
					dstr_printf(&label, "%s %.*s", id, (int)(desc_end - desc), desc);
				else
					dstr_copy(&label, id);

				obs_property_list_add_string(list, label.array, id);
				dstr_free(&label);
			}
		}

		p = eol;
		while (*p == '\n' || *p == '\r')
			p++;
	}
}

void fill_camera_sizes_from_info(obs_property_t *list, const char *info, const char *camera_id)
{
	obs_property_list_clear(list);
	obs_property_list_add_string(list, "", "");

	if (!info || !*info || !camera_id || !*camera_id)
		return;

	static const char cam_prefix[] = "--camera-id=";
	const size_t cam_prefix_len = sizeof(cam_prefix) - 1;
	size_t target_len = strlen(camera_id);

	bool in_camera = false;
	bool in_high_speed = false;

	const char *p = info;
	while (*p) {
		const char *eol = p;
		while (*eol && *eol != '\n' && *eol != '\r')
			eol++;

		const char *line = p;
		while (line < eol && (*line == ' ' || *line == '\t'))
			line++;

		size_t line_len = (size_t)(eol - line);
		if (line_len > cam_prefix_len && strncmp(line, cam_prefix, cam_prefix_len) == 0) {
			const char *id_start = line + cam_prefix_len;
			const char *id_end = id_start;
			while (id_end < eol && *id_end != ' ' && *id_end != '\t')
				id_end++;
			size_t id_len = (size_t)(id_end - id_start);
			in_camera = (id_len == target_len && strncmp(id_start, camera_id, target_len) == 0);
			in_high_speed = false;
		} else if (in_camera) {
			if (line_len >= 10 && strncmp(line, "High speed", 10) == 0) {
				in_high_speed = true;
			} else if (!in_high_speed && line_len > 2 && line[0] == '-' && line[1] == ' ') {
				const char *sz_start = line + 2;
				const char *sz_end = sz_start;
				while (sz_end < eol && *sz_end != ' ' && *sz_end != '\t')
					sz_end++;
				size_t sz_len = (size_t)(sz_end - sz_start);
				if (sz_len > 0 && sz_len < 32 && memchr(sz_start, 'x', sz_len) != NULL) {
					char sz[32];
					memcpy(sz, sz_start, sz_len);
					sz[sz_len] = 0;
					obs_property_list_add_string(list, sz, sz);
				}
			}
		}

		p = eol;
		while (*p == '\n' || *p == '\r')
			p++;
	}
}
