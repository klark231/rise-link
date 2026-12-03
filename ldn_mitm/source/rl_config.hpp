#pragma once
// sdmc:/config/rise_link/config.ini (written with defaults the first time):
//   mode = hub        hub: the games below play through hub servers (the mhrise-recomp port's); lan: ldn_mitm's LAN
//                     play for them too. Every other game always gets ldn_mitm's LAN play. (The overlay's switch.)
//   servers = host[:port], host[:port]   the hub servers (port 39510 when left out)
//   key =             the matchmaking key: only players with the same key see each other's rooms (empty: public)
//   sockets = 1       1: carry the game's packets through the hub (0: rooms list and join, no game data)
//   games = 0100B04011742000   the games that use the hub (comma separated; MH Rise by default)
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
        int game_count = 0;
        u64 games[8] = {};
        int server_count = 0;
        Server servers[8];
        char key[128] = {};
    };

    void LoadConfig();
    const Config &GetConfig();
    /* One of the games in config.ini's list */
    bool IsGame(u64 program_id);
    /* That game, with mode = hub: it plays through the hub servers (every other game: ldn_mitm's LAN play) */
    bool Crossplay(u64 program_id);
}
