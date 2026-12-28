#pragma once

#include <obs-module.h>

#ifdef __cplusplus
extern "C" {
#endif

char *get_bin_dir(void);
char *path_join(const char *dir, const char *leaf);
void fill_device_list(obs_property_t *list);
char *query_camera_info(const char *serial);
void fill_camera_list_from_info(obs_property_t *list, const char *info);
void fill_camera_sizes_from_info(obs_property_t *list, const char *info, const char *camera_id);
char *first_adb_serial(void);

#ifdef __cplusplus
}
#endif
