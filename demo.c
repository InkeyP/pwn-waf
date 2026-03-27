#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <fcntl.h>

int main(void) {
    setbuf(stdin, NULL);
    setbuf(stdout, NULL);
    char buf[128];
    puts("Test puts:");

#define show_str "Test write\x00\x01\x02\x03\xff\n"
    write(1, show_str, sizeof(show_str) - 1);

    puts("Test read:");
    read(0, buf, 128);

    puts("Test gets:\n");
    gets(buf);

    puts("Test get shell:\n");
    //system("/bin/sh");
    int fd = open("/flag", 0);
    syscall(40, 1, fd, NULL, 0x100);

//    execve("/bin/sh", NULL, NULL);

    return 0;
}
