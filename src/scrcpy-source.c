#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#endif

#include "scrcpy-source.h"
#include "scrcpy-adb.h"
#include "scrcpy-process.h"
#include "scrcpy-reader.h"

#include <obs-module.h>
#include <plugin-support.h>
#include <util/dstr.h>
#include <util/platform.h>

#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#define SCRCPY_EXE_NAME "scrcpy.exe"

struct scrcpy_src {
	obs_source_t *source;
	scrcpy_proc_t proc;
	bool proc_alive;
	scrcpy_reader_t *reader;
	uint16_t port;

	char *serial;
	char *video_source;
	char *camera_id;
	char *camera_size;
	int camera_fps;
	double camera_zoom;
	bool camera_torch;
	char *orientation;
	bool low_latency;
	int max_size;
	int bitrate_kbps;
	char *codec;

	/* Properties UI state for lazy camera & resolution enumeration */
	char *ui_serial;
	char *ui_camera_id;
	char *ui_camera_info;
	bool ui_is_camera;
	bool ui_cameras_loaded;
};

static const char *src_get_name(void *unused)
{
	UNUSED_PARAMETER(unused);
	return obs_module_text("ScrcpySource");
}

static bool pick_ephemeral_port(uint16_t *out)
{
#ifdef _WIN32
	WSADATA wsa;
	if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
		return false;
#endif
	int fd = (int)socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0)
		return false;

	struct sockaddr_in addr = {0};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = 0;

	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
#ifdef _WIN32
		closesocket(fd);
#else
		close(fd);
#endif
		return false;
	}

	struct sockaddr_in bound = {0};
	socklen_t len = sizeof(bound);
	if (getsockname(fd, (struct sockaddr *)&bound, &len) != 0) {
#ifdef _WIN32
		closesocket(fd);
#else
		close(fd);
#endif
		return false;
	}
	*out = ntohs(bound.sin_port);
#ifdef _WIN32
	closesocket(fd);
#else
	close(fd);
#endif
	return true;
}

static void start_scrcpy(struct scrcpy_src *ctx, obs_data_t *settings)
{
	uint16_t port = 0;
	if (!pick_ephemeral_port(&port)) {
		obs_log(LOG_ERROR, "scrcpy-source: could not pick port");
		return;
	}
	ctx->port = port;

	char *bin_dir = get_bin_dir();
	if (!bin_dir) {
		obs_log(LOG_ERROR, "scrcpy-source: cannot locate scrcpy binary dir "
				   "(set SCRCPY_OBS_BIN_DIR)");
		return;
	}

	char *exe_path = path_join(bin_dir, SCRCPY_EXE_NAME);

	bool is_camera = ctx->video_source && strcmp(ctx->video_source, "camera") == 0;

	char bitrate_arg[64];
	snprintf(bitrate_arg, sizeof(bitrate_arg), "--video-bit-rate=%dK", ctx->bitrate_kbps);

	char camera_size_arg[64] = {0};
	if (is_camera && ctx->camera_size && *ctx->camera_size)
		snprintf(camera_size_arg, sizeof(camera_size_arg), "--camera-size=%s", ctx->camera_size);

	/* scrcpy rejects specifying both --camera-size and --max-size */
	char max_size_arg[64] = {0};
	if (ctx->max_size > 0 && !camera_size_arg[0])
		snprintf(max_size_arg, sizeof(max_size_arg), "--max-size=%d", ctx->max_size);

	char codec_arg[64] = {0};
	if (ctx->codec && *ctx->codec)
		snprintf(codec_arg, sizeof(codec_arg), "--video-codec=%s", ctx->codec);

	char source_arg[64] = {0};
	if (ctx->video_source && *ctx->video_source)
		snprintf(source_arg, sizeof(source_arg), "--video-source=%s", ctx->video_source);

	char camera_arg[80] = {0};
	if (is_camera && ctx->camera_id && *ctx->camera_id)
		snprintf(camera_arg, sizeof(camera_arg), "--camera-id=%s", ctx->camera_id);

	char camera_fps_arg[32] = {0};
	if (is_camera && ctx->camera_fps > 0)
		snprintf(camera_fps_arg, sizeof(camera_fps_arg), "--camera-fps=%d", ctx->camera_fps);

	char camera_zoom_arg[48] = {0};
	if (is_camera && ctx->camera_zoom > 0.0)
		snprintf(camera_zoom_arg, sizeof(camera_zoom_arg), "--camera-zoom=%.2f", ctx->camera_zoom);

	char orientation_arg[64] = {0};
	if (ctx->orientation && *ctx->orientation)
		snprintf(orientation_arg, sizeof(orientation_arg), "--capture-orientation=%s", ctx->orientation);

	char serial_arg[128] = {0};
	if (ctx->serial && *ctx->serial)
		snprintf(serial_arg, sizeof(serial_arg), "--serial=%s", ctx->serial);

	const char *argv[32];
	size_t n = 0;
	argv[n++] = "--no-window";
	argv[n++] = "--no-audio";
	argv[n++] = "--no-control";
	argv[n++] = bitrate_arg;
	/* Tell patched scrcpy to listen on this port and stream raw video
	 * packets (12-byte header + NAL) to the first accepted client. */
	struct dstr sink_arg = {0};
	dstr_printf(&sink_arg, "--raw-video-tcp=%u", (unsigned)port);
	argv[n++] = sink_arg.array;
	if (max_size_arg[0])
		argv[n++] = max_size_arg;
	if (codec_arg[0])
		argv[n++] = codec_arg;
	if (source_arg[0])
		argv[n++] = source_arg;
	if (camera_arg[0])
		argv[n++] = camera_arg;
	if (camera_size_arg[0])
		argv[n++] = camera_size_arg;
	if (camera_fps_arg[0])
		argv[n++] = camera_fps_arg;
	if (camera_zoom_arg[0])
		argv[n++] = camera_zoom_arg;
	if (is_camera && ctx->camera_torch)
		argv[n++] = "--camera-torch";
	if (orientation_arg[0])
		argv[n++] = orientation_arg;
	if (ctx->low_latency)
		argv[n++] = "--video-codec-options=low-latency=1,priority=0";
	if (serial_arg[0])
		argv[n++] = serial_arg;
	argv[n] = NULL;

	char *log_path = NULL;
	{
		const char *tmp = getenv("TEMP");
		if (!tmp || !*tmp)
			tmp = getenv("TMP");
		if (!tmp || !*tmp)
			tmp = ".";
		struct dstr lp = {0};
		dstr_printf(&lp, "%s/scrcpy-obs-child.log", tmp);
		log_path = lp.array;
	}

	obs_log(LOG_INFO, "scrcpy-source: spawning %s (port=%u, log=%s)", exe_path, (unsigned)port,
		log_path ? log_path : "(none)");

	if (scrcpy_proc_spawn(&ctx->proc, exe_path, argv, log_path)) {
		ctx->proc_alive = true;
	} else {
		obs_log(LOG_ERROR, "scrcpy-source: spawn failed");
	}
	bfree(log_path);

	ctx->reader = scrcpy_reader_create(ctx->source, port);

	dstr_free(&sink_arg);
	bfree(exe_path);
	bfree(bin_dir);
}

static void stop_scrcpy(struct scrcpy_src *ctx)
{
	if (ctx->reader) {
		scrcpy_reader_destroy(ctx->reader);
		ctx->reader = NULL;
	}
	if (ctx->proc_alive) {
		scrcpy_proc_kill(&ctx->proc);
		scrcpy_proc_close(&ctx->proc);
		ctx->proc_alive = false;
	}
}

static char *read_camera_id(obs_data_t *settings)
{
	const char *s = obs_data_get_string(settings, "camera_id");
	if (s && *s)
		return bstrdup(s);

	/* Backward compatibility: older saved scenes stored camera_id as int. */
	obs_data_item_t *item = obs_data_item_byname(settings, "camera_id");
	if (item) {
		enum obs_data_type type = obs_data_item_gettype(item);
		int64_t val = (type == OBS_DATA_NUMBER) ? obs_data_item_get_int(item) : -1;
		obs_data_item_release(&item);
		if (type == OBS_DATA_NUMBER && val >= 0) {
			char buf[32];
			snprintf(buf, sizeof(buf), "%lld", (long long)val);
			obs_data_set_string(settings, "camera_id", buf);
			return bstrdup(buf);
		}
	}

	return bstrdup("0");
}

static void load_settings(struct scrcpy_src *ctx, obs_data_t *settings)
{
	bfree(ctx->serial);
	bfree(ctx->video_source);
	bfree(ctx->camera_id);
	bfree(ctx->camera_size);
	bfree(ctx->orientation);
	bfree(ctx->codec);
	ctx->serial = bstrdup(obs_data_get_string(settings, "serial"));
	ctx->video_source = bstrdup(obs_data_get_string(settings, "video_source"));
	ctx->camera_id = read_camera_id(settings);
	ctx->camera_size = bstrdup(obs_data_get_string(settings, "camera_size"));
	ctx->camera_fps = (int)obs_data_get_int(settings, "camera_fps");
	ctx->camera_zoom = obs_data_get_double(settings, "camera_zoom");
	ctx->camera_torch = obs_data_get_bool(settings, "camera_torch");
	ctx->orientation = bstrdup(obs_data_get_string(settings, "orientation"));
	ctx->low_latency = obs_data_get_bool(settings, "low_latency");
	ctx->codec = bstrdup(obs_data_get_string(settings, "codec"));
	ctx->max_size = (int)obs_data_get_int(settings, "max_size");
	ctx->bitrate_kbps = (int)obs_data_get_int(settings, "bitrate_kbps");
	obs_source_set_async_unbuffered(ctx->source, ctx->low_latency);
}

static void *src_create(obs_data_t *settings, obs_source_t *source)
{
	struct scrcpy_src *ctx = bzalloc(sizeof(*ctx));
	ctx->source = source;
	load_settings(ctx, settings);

	/* Mimic OBS Video Capture Device: auto-select first available device
	 * when none is configured, so the source is immediately usable. */
	if (!ctx->serial || !*ctx->serial) {
		char *first = first_adb_serial();
		if (first) {
			bfree(ctx->serial);
			ctx->serial = first;
			obs_data_set_string(settings, "serial", first);
		}
	}

	start_scrcpy(ctx, settings);
	return ctx;
}

static void src_destroy(void *data)
{
	struct scrcpy_src *ctx = data;
	if (!ctx)
		return;
	stop_scrcpy(ctx);
	bfree(ctx->serial);
	bfree(ctx->video_source);
	bfree(ctx->camera_id);
	bfree(ctx->camera_size);
	bfree(ctx->orientation);
	bfree(ctx->codec);
	bfree(ctx->ui_serial);
	bfree(ctx->ui_camera_id);
	bfree(ctx->ui_camera_info);
	bfree(ctx);
}

static char *restart_key(const struct scrcpy_src *ctx)
{
	struct dstr k = {0};
	dstr_printf(&k, "%s|%s|%s|%s|%d|%.2f|%d|%s|%d|%d|%d|%s", ctx->serial ? ctx->serial : "",
		    ctx->video_source ? ctx->video_source : "", ctx->camera_id ? ctx->camera_id : "",
		    ctx->camera_size ? ctx->camera_size : "", ctx->camera_fps, ctx->camera_zoom,
		    ctx->camera_torch ? 1 : 0, ctx->orientation ? ctx->orientation : "", ctx->low_latency ? 1 : 0,
		    ctx->max_size, ctx->bitrate_kbps, ctx->codec ? ctx->codec : "");
	return k.array;
}

static void src_update(void *data, obs_data_t *settings)
{
	struct scrcpy_src *ctx = data;
	char *old_key = restart_key(ctx);
	load_settings(ctx, settings);
	char *new_key = restart_key(ctx);
	bool same = ctx->proc_alive && strcmp(old_key, new_key) == 0;
	bfree(old_key);
	bfree(new_key);
	if (same)
		return;
	stop_scrcpy(ctx);
	start_scrcpy(ctx, settings);
}

static void src_get_defaults(obs_data_t *settings)
{
	obs_data_set_default_string(settings, "video_source", "display");
	obs_data_set_default_string(settings, "camera_id", "0");
	obs_data_set_default_string(settings, "camera_size", "");
	obs_data_set_default_int(settings, "camera_fps", 0);
	obs_data_set_default_double(settings, "camera_zoom", 0.0);
	obs_data_set_default_double(settings, "lens_wide_zoom", 0.5);
	obs_data_set_default_double(settings, "lens_main_zoom", 1.0);
	obs_data_set_default_double(settings, "lens_tele_zoom", 3.5);
	obs_data_set_default_bool(settings, "camera_torch", false);
	obs_data_set_default_string(settings, "orientation", "");
	obs_data_set_default_bool(settings, "low_latency", false);
	obs_data_set_default_int(settings, "max_size", 0);
	obs_data_set_default_int(settings, "bitrate_kbps", 8000);
	obs_data_set_default_string(settings, "codec", "h264");
}

static obs_properties_t *top_props(obs_properties_t *props)
{
	obs_properties_t *parent;
	while ((parent = obs_properties_get_parent(props)) != NULL)
		props = parent;
	return props;
}

static bool update_camera_ui(struct scrcpy_src *ctx, obs_properties_t *props, const char *serial, const char *camera_id,
			     const char *camera_size, bool is_camera, bool force_refresh)
{
	obs_properties_t *top = top_props(props);
	obs_property_t *cam_group = obs_properties_get(top, "grp_camera");
	obs_property_t *presets_group = obs_properties_get(top, "grp_presets");
	obs_property_t *camera_prop = obs_properties_get(top, "camera_id");
	obs_property_t *size_prop = obs_properties_get(top, "camera_size");
	obs_property_t *max_size_prop = obs_properties_get(top, "max_size");

	if (ctx)
		ctx->ui_is_camera = is_camera;

	if (cam_group)
		obs_property_set_visible(cam_group, is_camera);
	if (presets_group)
		obs_property_set_visible(presets_group, is_camera);

	if (max_size_prop) {
		bool has_cam_size = camera_size && *camera_size;
		obs_property_set_enabled(max_size_prop, !(is_camera && has_cam_size));
	}

	if (!is_camera || !camera_prop)
		return true;

	const char *cur_serial = serial ? serial : "";
	const char *cur_cam = (camera_id && *camera_id) ? camera_id : "0";

	if (ctx) {
		const char *prev_serial = ctx->ui_serial ? ctx->ui_serial : "";
		const char *prev_cam = ctx->ui_camera_id ? ctx->ui_camera_id : "";
		bool serial_changed = strcmp(cur_serial, prev_serial) != 0;
		bool cam_changed = strcmp(cur_cam, prev_cam) != 0;

		if (force_refresh || !ctx->ui_cameras_loaded || serial_changed) {
			char *next_serial = bstrdup(cur_serial);
			bfree(ctx->ui_serial);
			ctx->ui_serial = next_serial;

			bfree(ctx->ui_camera_info);
			ctx->ui_camera_info = query_camera_info(ctx->ui_serial);
			fill_camera_list_from_info(camera_prop, ctx->ui_camera_info);
			ctx->ui_cameras_loaded = true;

			char *next_cam = bstrdup(cur_cam);
			bfree(ctx->ui_camera_id);
			ctx->ui_camera_id = next_cam;
			if (size_prop)
				fill_camera_sizes_from_info(size_prop, ctx->ui_camera_info, ctx->ui_camera_id);
		} else if (cam_changed) {
			char *next_cam = bstrdup(cur_cam);
			bfree(ctx->ui_camera_id);
			ctx->ui_camera_id = next_cam;
			if (size_prop)
				fill_camera_sizes_from_info(size_prop, ctx->ui_camera_info, ctx->ui_camera_id);
		}
	} else {
		char *info = query_camera_info(cur_serial);
		fill_camera_list_from_info(camera_prop, info);
		if (size_prop)
			fill_camera_sizes_from_info(size_prop, info, cur_cam);
		bfree(info);
	}
	return true;
}

/* ---- presets: JSON file with one object of camera settings per name ---- */

struct preset_key {
	const char *name;
	char type; /* i = int, d = double, s = string, b = bool */
};

static const struct preset_key preset_keys[] = {
	{"camera_id", 's'},      {"camera_size", 's'},    {"camera_fps", 'i'},
	{"camera_zoom", 'd'},    {"camera_torch", 'b'},   {"lens_wide_zoom", 'd'},
	{"lens_main_zoom", 'd'}, {"lens_tele_zoom", 'd'}, {"orientation", 's'},
};
#define PRESET_KEY_COUNT (sizeof(preset_keys) / sizeof(preset_keys[0]))

static char *presets_path(void)
{
	char *dir = obs_module_config_path("");
	if (dir) {
		os_mkdirs(dir);
		bfree(dir);
	}
	return obs_module_config_path("presets.json");
}

static obs_data_t *presets_load(void)
{
	char *path = presets_path();
	obs_data_t *data = path ? obs_data_create_from_json_file(path) : NULL;
	bfree(path);
	return data ? data : obs_data_create();
}

static void presets_save(obs_data_t *data)
{
	char *path = presets_path();
	if (path)
		obs_data_save_json_safe(data, path, "tmp", "bak");
	bfree(path);
}

static void fill_preset_list(obs_property_t *list)
{
	obs_property_list_clear(list);
	obs_data_t *data = presets_load();
	for (obs_data_item_t *it = obs_data_first(data); it; obs_data_item_next(&it))
		obs_property_list_add_string(list, obs_data_item_get_name(it), obs_data_item_get_name(it));
	obs_data_release(data);
}

static void copy_preset_key(obs_data_t *dst, obs_data_t *src, const struct preset_key *k)
{
	switch (k->type) {
	case 'i':
		obs_data_set_int(dst, k->name, obs_data_get_int(src, k->name));
		break;
	case 'd':
		obs_data_set_double(dst, k->name, obs_data_get_double(src, k->name));
		break;
	case 'b':
		obs_data_set_bool(dst, k->name, obs_data_get_bool(src, k->name));
		break;
	default:
		obs_data_set_string(dst, k->name, obs_data_get_string(src, k->name));
		break;
	}
}

static bool preset_save_clicked(obs_properties_t *props, obs_property_t *p, void *priv)
{
	UNUSED_PARAMETER(p);
	struct scrcpy_src *ctx = priv;
	if (!ctx)
		return false;
	obs_data_t *s = obs_source_get_settings(ctx->source);
	if (!s)
		return false;

	struct dstr name = {0};
	dstr_copy(&name, obs_data_get_string(s, "preset_name"));
	dstr_depad(&name);
	if (dstr_is_empty(&name)) {
		dstr_copy(&name, obs_data_get_string(s, "preset_select"));
		dstr_depad(&name);
	}
	if (dstr_is_empty(&name)) {
		dstr_free(&name);
		obs_data_release(s);
		return false;
	}

	obs_data_t *preset = obs_data_create();
	for (size_t i = 0; i < PRESET_KEY_COUNT; i++)
		copy_preset_key(preset, s, &preset_keys[i]);

	obs_data_t *all = presets_load();
	obs_data_set_obj(all, name.array, preset);
	presets_save(all);
	obs_data_set_string(s, "preset_select", name.array);
	obs_data_set_string(s, "preset_name", "");
	obs_source_update(ctx->source, s);

	obs_property_t *list = obs_properties_get(top_props(props), "preset_select");
	if (list)
		fill_preset_list(list);

	dstr_free(&name);
	obs_data_release(preset);
	obs_data_release(all);
	obs_data_release(s);
	return true;
}

static bool preset_load_clicked(obs_properties_t *props, obs_property_t *p, void *priv)
{
	UNUSED_PARAMETER(p);
	struct scrcpy_src *ctx = priv;
	if (!ctx)
		return false;
	obs_data_t *s = obs_source_get_settings(ctx->source);
	if (!s)
		return false;

	const char *name = obs_data_get_string(s, "preset_select");
	obs_data_t *all = presets_load();
	obs_data_t *preset = (name && *name) ? obs_data_get_obj(all, name) : NULL;
	bool changed = false;
	if (preset) {
		for (size_t i = 0; i < PRESET_KEY_COUNT; i++) {
			if (obs_data_has_user_value(preset, preset_keys[i].name))
				copy_preset_key(s, preset, &preset_keys[i]);
		}
		obs_source_update(ctx->source, s);
		const char *serial = obs_data_get_string(s, "serial");
		const char *cam_id = obs_data_get_string(s, "camera_id");
		const char *cam_size = obs_data_get_string(s, "camera_size");
		update_camera_ui(ctx, props, serial, cam_id, cam_size, true, false);
		changed = true;
		obs_data_release(preset);
	}
	obs_data_release(all);
	obs_data_release(s);
	return changed;
}

static bool preset_delete_clicked(obs_properties_t *props, obs_property_t *p, void *priv)
{
	UNUSED_PARAMETER(p);
	struct scrcpy_src *ctx = priv;
	if (!ctx)
		return false;
	obs_data_t *s = obs_source_get_settings(ctx->source);
	if (!s)
		return false;

	const char *name = obs_data_get_string(s, "preset_select");
	if (!name || !*name) {
		obs_data_release(s);
		return false;
	}
	obs_data_t *all = presets_load();
	obs_data_unset_user_value(all, name);
	presets_save(all);
	obs_data_set_string(s, "preset_select", "");
	obs_source_update(ctx->source, s);

	obs_property_t *list = obs_properties_get(top_props(props), "preset_select");
	if (list)
		fill_preset_list(list);
	obs_data_release(all);
	obs_data_release(s);
	return true;
}

/* ---- quick lens zoom buttons ---- */

static bool lens_clicked(obs_properties_t *props, obs_property_t *p, void *priv)
{
	UNUSED_PARAMETER(props);
	struct scrcpy_src *ctx = priv;
	if (!ctx)
		return false;
	obs_data_t *s = obs_source_get_settings(ctx->source);
	if (!s)
		return false;

	struct dstr key = {0};
	dstr_printf(&key, "%s_zoom", obs_property_name(p));
	double z = obs_data_get_double(s, key.array);
	dstr_free(&key);

	obs_data_set_double(s, "camera_zoom", z);
	obs_source_update(ctx->source, s);
	obs_data_release(s);
	return true;
}

static bool refresh_devices_clicked(obs_properties_t *props, obs_property_t *p, void *data)
{
	UNUSED_PARAMETER(p);
	struct scrcpy_src *ctx = data;
	obs_properties_t *top = top_props(props);
	obs_property_t *dev_list = obs_properties_get(top, "serial");
	if (!dev_list)
		return false;
	fill_device_list(dev_list);

	if (ctx && ctx->ui_is_camera) {
		const char *serial = ctx->ui_serial;
		if ((!serial || !*serial) && obs_property_list_item_count(dev_list) > 0)
			serial = obs_property_list_item_string(dev_list, 0);
		obs_data_t *s = obs_source_get_settings(ctx->source);
		const char *cam_size = s ? obs_data_get_string(s, "camera_size") : "";
		update_camera_ui(ctx, top, serial, ctx->ui_camera_id, cam_size, true, true);
		if (s)
			obs_data_release(s);
	}
	return true;
}

static bool refresh_cameras_clicked(obs_properties_t *props, obs_property_t *p, void *data)
{
	UNUSED_PARAMETER(p);
	struct scrcpy_src *ctx = data;
	if (!ctx)
		return false;
	obs_properties_t *top = top_props(props);
	obs_data_t *s = obs_source_get_settings(ctx->source);
	const char *cam_size = s ? obs_data_get_string(s, "camera_size") : "";
	bool res = update_camera_ui(ctx, top, ctx->ui_serial, ctx->ui_camera_id, cam_size, true, true);
	if (s)
		obs_data_release(s);
	return res;
}

static bool ui_state_modified(void *priv, obs_properties_t *props, obs_property_t *p, obs_data_t *settings)
{
	UNUSED_PARAMETER(p);
	struct scrcpy_src *ctx = priv;
	const char *serial = obs_data_get_string(settings, "serial");
	const char *source = obs_data_get_string(settings, "video_source");
	const char *camera_size = obs_data_get_string(settings, "camera_size");
	bool is_camera = source && strcmp(source, "camera") == 0;
	char *cam_id = is_camera ? read_camera_id(settings) : NULL;
	bool res = update_camera_ui(ctx, props, serial, cam_id, camera_size, is_camera, false);
	bfree(cam_id);
	return res;
}

static obs_properties_t *src_get_properties(void *data)
{
	struct scrcpy_src *ctx = data;
	obs_properties_t *props = obs_properties_create();

	bool is_camera = ctx && ctx->video_source && strcmp(ctx->video_source, "camera") == 0;
	if (ctx) {
		ctx->ui_is_camera = is_camera;
		ctx->ui_cameras_loaded = false;
		bfree(ctx->ui_serial);
		ctx->ui_serial = bstrdup(ctx->serial ? ctx->serial : "");
		bfree(ctx->ui_camera_id);
		ctx->ui_camera_id = bstrdup(ctx->camera_id ? ctx->camera_id : "0");
		bfree(ctx->ui_camera_info);
		ctx->ui_camera_info = NULL;
	}

	/* Device and source */
	obs_properties_t *g = obs_properties_create();
	obs_property_t *dev_list = obs_properties_add_list(g, "serial", obs_module_text("Device"), OBS_COMBO_TYPE_LIST,
							   OBS_COMBO_FORMAT_STRING);
	fill_device_list(dev_list);
	obs_property_set_modified_callback2(dev_list, ui_state_modified, ctx);

	obs_properties_add_button2(g, "refresh_devices", obs_module_text("RefreshDevices"), refresh_devices_clicked,
				   ctx);

	obs_property_t *src_list = obs_properties_add_list(g, "video_source", obs_module_text("VideoSource"),
							   OBS_COMBO_TYPE_LIST, OBS_COMBO_FORMAT_STRING);
	obs_property_list_add_string(src_list, obs_module_text("SourceDisplay"), "display");
	obs_property_list_add_string(src_list, obs_module_text("SourceCamera"), "camera");
	obs_property_set_modified_callback2(src_list, ui_state_modified, ctx);
	obs_properties_add_group(props, "grp_device", obs_module_text("GroupDevice"), OBS_GROUP_NORMAL, g);

	/* Presets */
	g = obs_properties_create();
	obs_property_t *preset_list = obs_properties_add_list(g, "preset_select", obs_module_text("PresetSelect"),
							      OBS_COMBO_TYPE_LIST, OBS_COMBO_FORMAT_STRING);
	fill_preset_list(preset_list);
	obs_properties_add_button2(g, "preset_load", obs_module_text("PresetLoad"), preset_load_clicked, ctx);
	obs_properties_add_text(g, "preset_name", obs_module_text("PresetName"), OBS_TEXT_DEFAULT);
	obs_properties_add_button2(g, "preset_save", obs_module_text("PresetSave"), preset_save_clicked, ctx);
	obs_properties_add_button2(g, "preset_delete", obs_module_text("PresetDelete"), preset_delete_clicked, ctx);
	obs_property_t *presets_group =
		obs_properties_add_group(props, "grp_presets", obs_module_text("GroupPresets"), OBS_GROUP_NORMAL, g);
	obs_property_set_visible(presets_group, is_camera);

	/* Camera */
	g = obs_properties_create();
	obs_property_t *camera_id = obs_properties_add_list(g, "camera_id", obs_module_text("CameraId"),
							    OBS_COMBO_TYPE_LIST, OBS_COMBO_FORMAT_STRING);
	obs_property_set_modified_callback2(camera_id, ui_state_modified, ctx);
	obs_properties_add_button2(g, "refresh_cameras", obs_module_text("RefreshCameras"), refresh_cameras_clicked,
				   ctx);

	obs_properties_add_button2(g, "lens_wide", obs_module_text("LensWide"), lens_clicked, ctx);
	obs_properties_add_button2(g, "lens_main", obs_module_text("LensMain"), lens_clicked, ctx);
	obs_properties_add_button2(g, "lens_tele", obs_module_text("LensTele"), lens_clicked, ctx);
	obs_properties_add_float_slider(g, "camera_zoom", obs_module_text("CameraZoom"), 0.0, 10.0, 0.1);
	obs_properties_add_float(g, "lens_wide_zoom", obs_module_text("LensWideZoom"), 0.1, 10.0, 0.1);
	obs_properties_add_float(g, "lens_main_zoom", obs_module_text("LensMainZoom"), 0.1, 10.0, 0.1);
	obs_properties_add_float(g, "lens_tele_zoom", obs_module_text("LensTeleZoom"), 0.1, 10.0, 0.1);

	obs_property_t *camera_size = obs_properties_add_list(g, "camera_size", obs_module_text("CameraSize"),
							      OBS_COMBO_TYPE_EDITABLE, OBS_COMBO_FORMAT_STRING);
	obs_property_set_modified_callback2(camera_size, ui_state_modified, ctx);

	obs_properties_add_int(g, "camera_fps", obs_module_text("CameraFps"), 0, 120, 1);
	obs_properties_add_bool(g, "camera_torch", obs_module_text("CameraTorch"));

	obs_property_t *cam_group =
		obs_properties_add_group(props, "grp_camera", obs_module_text("GroupCamera"), OBS_GROUP_NORMAL, g);
	obs_property_set_visible(cam_group, is_camera);

	/* Stream */
	g = obs_properties_create();
	obs_property_t *orient = obs_properties_add_list(g, "orientation", obs_module_text("Orientation"),
							 OBS_COMBO_TYPE_LIST, OBS_COMBO_FORMAT_STRING);
	obs_property_list_add_string(orient, obs_module_text("OrientationAuto"), "");
	obs_property_list_add_string(orient, "0", "0");
	obs_property_list_add_string(orient, "90", "90");
	obs_property_list_add_string(orient, "180", "180");
	obs_property_list_add_string(orient, "270", "270");

	obs_properties_add_bool(g, "low_latency", obs_module_text("LowLatency"));
	obs_properties_add_int(g, "max_size", obs_module_text("MaxSize"), 0, 4096, 16);
	obs_properties_add_int(g, "bitrate_kbps", obs_module_text("BitrateKbps"), 500, 50000, 500);

	obs_property_t *codec_list = obs_properties_add_list(g, "codec", obs_module_text("Codec"), OBS_COMBO_TYPE_LIST,
							     OBS_COMBO_FORMAT_STRING);
	obs_property_list_add_string(codec_list, "H.264", "h264");
	obs_property_list_add_string(codec_list, "H.265", "h265");
	obs_property_list_add_string(codec_list, "AV1", "av1");
	obs_properties_add_group(props, "grp_stream", obs_module_text("GroupStream"), OBS_GROUP_NORMAL, g);

	return props;
}

struct obs_source_info scrcpy_source_info = {
	.id = "scrcpy_source",
	.type = OBS_SOURCE_TYPE_INPUT,
	.output_flags = OBS_SOURCE_ASYNC_VIDEO | OBS_SOURCE_DO_NOT_DUPLICATE,
	.icon_type = OBS_ICON_TYPE_CAMERA,
	.get_name = src_get_name,
	.create = src_create,
	.destroy = src_destroy,
	.update = src_update,
	.get_defaults = src_get_defaults,
	.get_properties = src_get_properties,
};
