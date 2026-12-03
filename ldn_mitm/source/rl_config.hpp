#pragma once
// sdmc:/config/rise_link/config.ini (written with defaults the first time):
//   mode = hub        hub: through hub servers (the mhrise-recomp port's); lan: ldn_mitm's LAN play, as before
//   servers = host[:port], host[:port]   the hub servers (port 39510 when left out)
//   key =             the matchmaking key: only players with the same key see each other's rooms (empty: public)
//   sockets = 1       0: don't step into games' sockets (hub play then can't carry game data; for testing)
// Read when the sysmodule starts and each time a game starts local play.
#include <stratosphere.hpp>

namespace rl {
    struct Server {
        char host[128] = {};
        u16 port = 0;
    };

    struct Config {
        bool hub = true;
        bool sockets = true;
        int server_count = 0;
        Server servers[8];
        char key[128] = {};
    };

    void LoadConfig();
    const Config &GetConfig();
}
