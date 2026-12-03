#include "rl_config.hpp"
#include "rl_log.hpp"
#include <cstring>
#include <cstdlib>

namespace rl {
    namespace {
        constexpr const char Path[] = "sdmc:/config/rise_link/config.ini";
        constexpr const char Default[] =
            "# rise-link: Monster Hunter Rise local play with the Android port (mhrise-recomp), through hub servers\n"
            "# mode = hub (crossplay through the hub servers) or lan (ldn_mitm's LAN play). Only the games below use the hub;\n"
            "# every other game always gets ldn_mitm's LAN play. The overlay's Crossplay switch changes this line; it counts\n"
            "# from the next time the game starts.\n"
            "mode = hub\n"
            "# hub servers, comma separated, host or host:port (39510 when left out)\n"
            "servers = meoli.viewdns.net\n"
            "# matchmaking key: the same on every player's console or phone (empty: the public room)\n"
            "key =\n"
            "# 1: carry the game's packets through the hub (needed to play; 0 only lists and joins rooms)\n"
            "sockets = 1\n"
            "# the games that use the hub (program IDs, comma separated)\n"
            "games = 0100B04011742000\n";

        constinit Config g_config;
        constinit ams::os::SdkMutex g_lock;

        void Trim(char *&s, char *&e) {
            while (s < e && (*s == ' ' || *s == '\t')) s++;
            while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r')) e--;
        }

        void AddServer(Config &c, const char *s, const char *e) {
            if (e <= s || c.server_count >= 8) return;
            Server &v = c.servers[c.server_count];
            size_t n = std::min<size_t>(e - s, sizeof(v.host) - 1);
            std::memcpy(v.host, s, n);
            v.host[n] = 0;
            v.port = 39510;
            if (char *colon = std::strrchr(v.host, ':'); colon) {
                *colon = 0;
                const int p = std::atoi(colon + 1);
                if (p > 0 && p < 65536) v.port = static_cast<u16>(p);
            }
            if (v.host[0]) c.server_count++;
        }
    }

    void LoadConfig() {
        Config c;
        char text[2048] = {};
        size_t size = 0;
        ams::fs::FileHandle f;
        if (R_SUCCEEDED(ams::fs::OpenFile(&f, Path, ams::fs::OpenMode_Read))) {
            ams::fs::ReadFile(&size, f, 0, text, sizeof(text) - 1);
            ams::fs::CloseFile(f);
        } else {
            ams::fs::CreateDirectory("sdmc:/config");
            ams::fs::CreateDirectory("sdmc:/config/rise_link");
            if (R_SUCCEEDED(ams::fs::CreateFile(Path, sizeof(Default) - 1)) &&
                R_SUCCEEDED(ams::fs::OpenFile(&f, Path, ams::fs::OpenMode_Write))) {
                ams::fs::WriteFile(f, 0, Default, sizeof(Default) - 1, ams::fs::WriteOption::Flush);
                ams::fs::CloseFile(f);
            }
            std::memcpy(text, Default, sizeof(Default) - 1);
            size = sizeof(Default) - 1;
        }
        text[size] = 0;
        bool servers_set = false;
        for (char *line = text; line && *line;) {
            char *end = std::strchr(line, '\n');
            char *next = end ? end + 1 : nullptr;
            if (!end) end = line + std::strlen(line);
            char *s = line, *e = end;
            Trim(s, e);
            if (s < e && *s != '#') {
                char *eq = static_cast<char *>(std::memchr(s, '=', e - s));
                if (eq) {
                    char *ks = s, *ke = eq, *vs = eq + 1, *ve = e;
                    Trim(ks, ke);
                    Trim(vs, ve);
                    const size_t kl = ke - ks, vl = ve - vs;
                    auto is = [&](const char *k) { return kl == std::strlen(k) && std::memcmp(ks, k, kl) == 0; };
                    auto val = [&](const char *v) { return vl == std::strlen(v) && std::memcmp(vs, v, vl) == 0; };
                    if (is("mode")) c.hub = !val("lan");
                    else if (is("sockets")) c.sockets = val("1");
                    else if (is("games")) {
                        c.game_count = 0;
                        for (char *p = vs; p < ve && c.game_count < 8;) {
                            char *end_num = nullptr;
                            const u64 id = std::strtoull(p, &end_num, 16);
                            if (end_num == p) { p++; continue; }
                            if (id) c.games[c.game_count++] = id;
                            p = end_num;
                        }
                    }
                    else if (is("key")) {
                        const size_t n = std::min(vl, sizeof(c.key) - 1);
                        std::memcpy(c.key, vs, n);
                        c.key[n] = 0;
                    } else if (is("servers")) {
                        servers_set = true;
                        char *p = vs;
                        while (p < ve) {
                            char *comma = static_cast<char *>(std::memchr(p, ',', ve - p));
                            char *q = comma ? comma : ve;
                            char *a = p, *b = q;
                            Trim(a, b);
                            AddServer(c, a, b);
                            p = q + 1;
                        }
                    }
                }
            }
            line = next;
        }
        if (c.game_count == 0) c.games[c.game_count++] = 0x0100B04011742000ull;  /* (MH Rise) */
        if (!servers_set) AddServer(c, "meoli.viewdns.net", "meoli.viewdns.net" + std::strlen("meoli.viewdns.net"));
        {
            std::scoped_lock lk(g_lock);
            g_config = c;
        }
        RL_LOG("config: mode %s, sockets %d, %d hub servers%s, key %s", c.hub ? "hub" : "lan", c.sockets, c.server_count,
               c.server_count ? "" : " (none: nothing to host on or find)", c.key[0] ? "set" : "empty (public room)");
        for (int i = 0; i < c.server_count; i++) RL_LOG("  server %s:%u", c.servers[i].host, c.servers[i].port);
    }

    const Config &GetConfig() {
        return g_config;
    }

    bool IsGame(u64 program_id) {
        const Config &c = g_config;
        for (int i = 0; i < c.game_count; i++)
            if (c.games[i] == program_id) return true;
        return false;
    }

    bool Crossplay(u64 program_id) {
        return g_config.hub && IsGame(program_id);
    }
}
