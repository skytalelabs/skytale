#include "client_process_env.h"

#include <stdlib.h>

ClientProcessEnv client_process_env_from_process(void) {
    const ClientProcessEnv env = {
        .user = getenv("USER"),
        .logname = getenv("LOGNAME"),
        .skytale_home = getenv("SKYTALE_HOME"),
        .home = getenv("HOME"),
        .api_key = getenv("SKYTALE_API_KEY"),
        .no_update = getenv("SKYTALE_NO_UPDATE"),
        .config_home = getenv("XDG_CONFIG_HOME"),
    };
    return env;
}
