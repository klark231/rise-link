#include "rl_log.hpp"
#include <cstdarg>
#include <cstring>

namespace rl {
    namespace {
        constexpr const char Dir[] = "sdmc:/config/rise_link";
        constexpr const char Path[] = "sdmc:/config/rise_link/log.txt";
        constexpr const char OldPath[] = "sdmc:/config/rise_link/log.old.txt";
        constexpr s64 MaxSize = 4 * 1024 * 1024;  // (then it stops: a session that long has shown what it will)
        constinit ams::os::SdkMutex g_lock;
        constinit s64 g_offset = 0;
        constinit bool g_ready = false;
    }

    void LogInit() {
        std::scoped_lock lk(g_lock);
        if (g_ready) return;
        ams::fs::CreateDirectory("sdmc:/config");
        ams::fs::CreateDirectory(Dir);
        bool has = false;
        if (R_SUCCEEDED(ams::fs::HasFile(&has, Path)) && has) {
            ams::fs::DeleteFile(OldPath);
            ams::fs::RenameFile(Path, OldPath);
        }
        if (R_FAILED(ams::fs::CreateFile(Path, 0))) return;
        g_offset = 0;
        g_ready = true;
    }

    void Log(const char *fmt, ...) {
        /* (an IPC call here would overwrite the request this thread is answering: keep it) */
        u8 tls_backup[0x100];
        std::memcpy(tls_backup, armGetTls(), sizeof(tls_backup));
        {
            std::scoped_lock lk(g_lock);
            if (g_ready && g_offset < MaxSize) {
                char buf[0x200];
                const s64 ms = ams::os::GetSystemTick().ToTimeSpan().GetMilliSeconds();
                int len = ams::util::TSNPrintf(buf, sizeof(buf), "[%6lld.%03lld] ", static_cast<long long>(ms / 1000),
                                               static_cast<long long>(ms % 1000));
                std::va_list vl;
                va_start(vl, fmt);
                len += ams::util::TVSNPrintf(buf + len, sizeof(buf) - len - 1, fmt, vl);
                va_end(vl);
                if (len > static_cast<int>(sizeof(buf)) - 2) len = sizeof(buf) - 2;
                buf[len++] = '\n';
                ams::fs::FileHandle f;
                if (R_SUCCEEDED(ams::fs::OpenFile(&f, Path, ams::fs::OpenMode_Write | ams::fs::OpenMode_AllowAppend))) {
                    if (R_SUCCEEDED(ams::fs::WriteFile(f, g_offset, buf, len, ams::fs::WriteOption::Flush))) g_offset += len;
                    ams::fs::CloseFile(f);
                }
            }
        }
        std::memcpy(armGetTls(), tls_backup, sizeof(tls_backup));
    }
}
