#ifndef ISOBOX_H
#define ISOBOX_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque handles. */
typedef struct IsoboxHandle IsoboxHandle;
typedef struct IsoboxSession IsoboxSession;
typedef struct IsoboxSubscription IsoboxSubscription;

/* Status codes returned by int32_t functions. */
#define ISOBOX_OK 0
#define ISOBOX_ERROR 1
#define ISOBOX_TIMEOUT 2

/*
 * All strings are UTF-8. Functions that return char* or write a char** out
 * parameter return heap-allocated strings on success; release them with
 * isobox_string_free. On failure, functions returning a pointer return NULL
 * and write a heap-allocated error message to *error_message (when non-NULL);
 * on success *error_message is set to NULL.
 */

IsoboxHandle* isobox_open(const char* root_utf8, char** error_message);
IsoboxHandle* isobox_open_default(char** error_message);
void isobox_close(IsoboxHandle* handle);

char* isobox_list_boxes_json(const IsoboxHandle* handle, char** error_message);
char* isobox_get_box_json(const IsoboxHandle* handle, const char* box_id,
                          char** error_message);

/* policy_toml may be NULL for the default policy. out_box_id may be NULL. */
int32_t isobox_create_box(IsoboxHandle* handle, const char* display_name,
                          const char* policy_toml, char** out_box_id,
                          char** error_message);
int32_t isobox_delete_box(IsoboxHandle* handle, const char* box_id,
                          char** error_message);
int32_t isobox_save_policy(IsoboxHandle* handle, const char* box_id,
                           const char* policy_toml, char** error_message);

char* isobox_list_snapshots_json(const IsoboxHandle* handle, const char* box_id,
                                 char** error_message);
int32_t isobox_create_snapshot(IsoboxHandle* handle, const char* box_id,
                               const char* name, char** error_message);
int32_t isobox_delete_snapshot(IsoboxHandle* handle, const char* box_id,
                               const char* name, char** error_message);
int32_t isobox_restore_snapshot(IsoboxHandle* handle, const char* box_id,
                                const char* name, char** error_message);
int32_t isobox_reset_data(IsoboxHandle* handle, const char* box_id,
                          char** error_message);
int32_t isobox_export(IsoboxHandle* handle, const char* box_id,
                      const char* rel_path_utf8, const char* host_dest_utf8,
                      char** error_message);

/* args_or_null and cwd_utf8_or_null may be NULL. */
IsoboxSession* isobox_start_session(IsoboxHandle* handle, const char* box_id,
                                    const char* exe_path_utf8,
                                    const char* args_or_null,
                                    const char* cwd_utf8_or_null,
                                    char** error_message);
uint32_t isobox_session_pid(const IsoboxSession* session);
int32_t isobox_session_stop(IsoboxSession* session, char** error_message);
/*
 * Blocks until the process tree exits. Call stop before wait to terminate
 * the tree; the session handle remains valid and must still be freed.
 */
int32_t isobox_session_wait(IsoboxSession* session, char** error_message);
void isobox_session_free(IsoboxSession* session);

IsoboxSubscription* isobox_subscribe(IsoboxHandle* handle,
                                     char** error_message);
/*
 * timeout_ms < 0 blocks indefinitely; 0 polls. Returns ISOBOX_OK with the
 * event JSON in *out_json, ISOBOX_TIMEOUT when no event arrived in time, or
 * ISOBOX_ERROR with *error_message set.
 */
int32_t isobox_subscription_next_json(IsoboxSubscription* subscription,
                                      int32_t timeout_ms, char** out_json,
                                      char** error_message);
void isobox_subscription_free(IsoboxSubscription* subscription);

void isobox_string_free(char* value);

/* v3 JSON/control extensions (UTF-8 JSON payloads). */
char* isobox_capabilities_json(const IsoboxHandle* handle, char** error_message);
char* isobox_box_summaries_json(const IsoboxHandle* handle, char** error_message);
char* isobox_box_metadata_json(const IsoboxHandle* handle, const char* box_id,
                               char** error_message);
int32_t isobox_set_box_metadata_json(IsoboxHandle* handle, const char* box_id,
                                     const char* metadata_json, char** error_message);
char* isobox_box_storage_report_json(const IsoboxHandle* handle, const char* box_id,
                                     char** error_message);
char* isobox_storage_report_json(const IsoboxHandle* handle, char** error_message);
char* isobox_virtual_layer_json(const IsoboxHandle* handle, const char* box_id,
                                const char* query_json_or_null, char** error_message);
char* isobox_list_snapshot_info_json(const IsoboxHandle* handle, const char* box_id,
                                     char** error_message);
char* isobox_list_sessions_json(const IsoboxHandle* handle, char** error_message);
char* isobox_list_processes_json(const IsoboxHandle* handle, const char* box_id,
                                 char** error_message);
char* isobox_list_connections_json(const IsoboxHandle* handle, const char* box_id,
                                   char** error_message);
char* isobox_query_audit_log_json(const IsoboxHandle* handle, const char* box_id,
                                  const char* query_json_or_null, char** error_message);
char* isobox_sync_audit_json(const IsoboxHandle* handle, const char* box_id,
                             char** error_message);
int32_t isobox_export_audit_log(const IsoboxHandle* handle, const char* box_id,
                                const char* query_json_or_null, const char* dest_utf8,
                                char** error_message);
char* isobox_simulate_rules_json(const IsoboxHandle* handle, const char* box_id,
                                 const char* request_json, char** error_message);
int32_t isobox_export_rule_pack(const IsoboxHandle* handle, const char* box_id,
                                const char* dest_utf8, char** error_message);
int32_t isobox_import_rule_pack(IsoboxHandle* handle, const char* box_id,
                                const char* source_utf8, const char* mode_utf8,
                                char** error_message);
int32_t isobox_export_box_archive(const IsoboxHandle* handle, const char* box_id,
                                  const char* dest_utf8, char** error_message);
int32_t isobox_import_box_archive(IsoboxHandle* handle, const char* archive_utf8,
                                  const char* display_name_or_null, char** out_box_id,
                                  char** error_message);
int32_t isobox_create_snapshot_online(IsoboxHandle* handle, const char* box_id,
                                      const char* name, char** error_message);
int32_t isobox_export_snapshot_archive(const IsoboxHandle* handle, const char* box_id,
                                       const char* name, const char* dest_utf8,
                                       char** error_message);
int32_t isobox_import_snapshot_archive(const IsoboxHandle* handle, const char* box_id,
                                       const char* archive_utf8, const char* name,
                                       char** error_message);
char* isobox_list_templates_json(const IsoboxHandle* handle, char** error_message);
char* isobox_get_template_json(const IsoboxHandle* handle, const char* template_id,
                               char** error_message);
int32_t isobox_save_template_json(IsoboxHandle* handle, const char* template_json,
                                  char** error_message);
int32_t isobox_delete_template(IsoboxHandle* handle, const char* template_id,
                               char** error_message);
int32_t isobox_apply_template_to_box(IsoboxHandle* handle, const char* box_id,
                                     const char* template_id, char** error_message);
int32_t isobox_reset_box_to_template(IsoboxHandle* handle, const char* box_id,
                                     char** error_message);
int32_t isobox_create_box_from_template(IsoboxHandle* handle, const char* display_name,
                                        const char* template_id, char** out_box_id,
                                        char** error_message);

#ifdef __cplusplus
}
#endif

#endif /* ISOBOX_H */
