/* Harmless. Asks the core of Windows directly instead of through its normal calls, the way malware gets around security tools. */
#include <windows.h>
int main(void) {
#ifdef _WIN64
    __asm__ volatile("movq %%rcx,%%r10; movl $0x34,%%eax; syscall" ::: "rax", "rcx", "r10", "r11");
#else
    __asm__ volatile("movl $0x34,%%eax; int $0x2e" ::: "eax", "edx");
#endif
    Sleep(1);
    return 0;
}
