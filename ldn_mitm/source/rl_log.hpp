#pragma once
// rise-link's own log: sdmc:/config/rise_link/log.txt, always on in hub mode (it's how a session that didn't work gets
// looked at). The previous run's log is kept as log.old.txt.
#include <stratosphere.hpp>

namespace rl {
    void LogInit();
    void Log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
}

#define RL_LOG(...) ::rl::Log(__VA_ARGS__)
