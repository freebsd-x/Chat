#pragma once
// Chat's own folder (~/.local/share/freebsdx/com.freebsdx.chat/chat), opened before the
// sandbox closes: what's kept of the account lives there, readable by nobody else.
#include <string>

namespace chat {
void openStore();
bool storeRead(const char* name, std::string& out);
bool storeWrite(const char* name, const std::string& data);     // whole or not at all
bool storeRemove(const char* name);
}  // namespace chat
