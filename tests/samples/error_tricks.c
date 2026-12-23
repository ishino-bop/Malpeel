/* Harmless. Each version causes an error on purpose and only does its "work" from its own error handler, the way malware hides from scanners.
   The work is a connection to 192.0.2.77, an address reserved for documentation that leads nowhere. Build with -DHOW=n -DVIA=n. */
#include <winsock2.h>
#include <windows.h>
__attribute__((used)) void work(void) {
    WSADATA w; struct sockaddr_in a = {0};
    WSAStartup(0x202, &w);
    SOCKET s = socket(2, 1, 6);
    a.sin_family = 2; a.sin_port = htons(4444); a.sin_addr.s_addr = inet_addr("192.0.2.77");
    connect(s, (void *)&a, sizeof a);
    send(s, "hello from the error handler", 28, 0);
    ExitProcess(0);
}
static LONG WINAPI vectored(EXCEPTION_POINTERS *e) { if (e->ExceptionRecord->ExceptionCode != 0x406D1388) work(); return 0; }
__attribute__((noinline, used)) void trouble(void) {
#if HOW == 0
    int *volatile p = 0; *(volatile int *)p = 1;  /* writes to address 0 */
#elif HOW == 1
    __asm__ volatile("int3");
#elif HOW == 2
    volatile int z = 0; z = 5 / z;
#elif HOW == 3
    __asm__ volatile("ud2");
#elif HOW == 4
    __asm__ volatile("int $0x2d; nop");
#elif HOW == 5
    __asm__ volatile("hlt");
#elif HOW == 6
#ifdef _WIN64
    __asm__ volatile("pushfq; orl $0x100,(%rsp); popfq; nop; nop");
#else
    __asm__ volatile("pushfl; orl $0x100,(%esp); popfl; nop; nop");
#endif
#elif HOW == 7
    RaiseException(0xE0001234, 0, 0, 0);
#elif HOW == 8
    *(volatile int *)0x13370000 = 1;            /* an address that isn't in use */
#endif
}
#if VIA == 2
#ifdef _WIN64
int filter(EXCEPTION_POINTERS *e, void *f) { return 1; }
void guarded(void);
__asm__(".text\n.globl guarded\n.def guarded; .scl 2; .type 32; .endef\n.seh_proc guarded\nguarded:\n pushq %rbx\n.seh_pushreg %rbx\n subq $32,%rsp\n.seh_stackalloc 32\n.seh_endprologue\n"
        "1: call trouble\n nop\n2: nop\n addq $32,%rsp\n popq %rbx\n ret\n3: call work\n addq $32,%rsp\n popq %rbx\n ret\n"
        ".seh_handler __C_specific_handler, @except\n.seh_handlerdata\n .long 1\n .rva 1b, 2b, filter, 3b\n.text\n.seh_endproc\n");
#else
static EXCEPTION_DISPOSITION __cdecl handler(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d) { work(); return 1; }
#endif
#endif
int main(void) {
#if VIA == 0
    AddVectoredExceptionHandler(1, vectored);
    trouble();
#elif VIA == 1
    SetUnhandledExceptionFilter(vectored);
    trouble();
#elif VIA == 2 && defined(_WIN64)
    guarded();
#elif VIA == 2
    __asm__ volatile("pushl %0; pushl %%fs:0; movl %%esp,%%fs:0" ::"r"(handler));
    trouble();
#endif
    return 0;
}
