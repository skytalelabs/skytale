/* The process strings main still needed, as one value.
 *
 * WHY IT IS A VALUE: seven variables decide who the device id is named
 * after, where the client's home and the MCP hosts' configs live, which
 * API key it starts with and
 * whether it may update itself. Read once into this value and handed
 * down, each of those decisions can be driven without setting a variable
 * and starting a process -- the same shape egress_policy_env.h gives the
 * egress policy's switches.
 *
 * Nothing is parsed here: unlike the policy's numeric and boolean
 * switches, every caller of these seven (device_id_username,
 * client_resolve_skytale_home, client_config_api_key, auto_update_enabled,
 * uninstall_from_env) takes the raw string and decides what it means
 * itself.
 */
#ifndef SKYTALE_CLIENT_PROCESS_ENV_H
#define SKYTALE_CLIENT_PROCESS_ENV_H

/* A member is NULL when its variable is unset. */
typedef struct {
    const char *user;          /* USER */
    const char *logname;       /* LOGNAME */
    const char *skytale_home;  /* SKYTALE_HOME */
    const char *home;          /* HOME */
    const char *api_key;       /* SKYTALE_API_KEY */
    const char *no_update;     /* SKYTALE_NO_UPDATE */
    const char *config_home;   /* XDG_CONFIG_HOME */
} ClientProcessEnv;

/* The one read site for each of the seven variables. */
ClientProcessEnv client_process_env_from_process(void);

#endif /* SKYTALE_CLIENT_PROCESS_ENV_H */
