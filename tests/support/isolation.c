#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do {if(!(x)){fprintf(stderr,"fixture failure line=%d errno=%d\n",__LINE__,errno);return 90;}}while(0)
int main(int argc,char **argv){
    alarm(4);
    CHECK(argc==3);
    CHECK(getuid()==0 && getgid()==0);
    CHECK(prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==1);
    struct __user_cap_header_struct h={_LINUX_CAPABILITY_VERSION_3,0};
    struct __user_cap_data_struct d[2]={{0}};
    CHECK(syscall(SYS_capget,&h,d)==0);
    for(int i=0;i<2;i++)CHECK(d[i].effective==0 && d[i].permitted==0 && d[i].inheritable==0);
    for(int fd=3;fd<256;fd++){errno=0;CHECK(fcntl(fd,F_GETFD)==-1 && errno==EBADF);}
    struct statvfs root;struct statfs work;
    CHECK(statvfs("/",&root)==0 && (root.f_flag&ST_RDONLY));
    CHECK(statfs("/work",&work)==0 && work.f_type==TMPFS_MAGIC);
    CHECK((uint64_t)work.f_blocks*(uint64_t)work.f_bsize<=8388608);
    CHECK(access("/proc",F_OK)==-1 && errno==ENOENT);
    CHECK(argv[2][0]=='/');
    CHECK(access(argv[2],F_OK)==-1 && errno==ENOENT);
    char route[4096];
    CHECK(snprintf(route,sizeof route,"/oldroot%s",argv[2])<(int)sizeof route);
    CHECK(access(route,F_OK)==-1 && errno==ENOENT);
    CHECK(snprintf(route,sizeof route,"../../../..%s",argv[2])<(int)sizeof route);
    CHECK(access(route,F_OK)==-1 && errno==ENOENT);
    errno=0;CHECK(open("/input",O_WRONLY)==-1 && errno==EROFS);
    char input[4097]={0};int fd=open("/input",O_RDONLY);CHECK(fd>=0);
    ssize_t n=read(fd,input,4096);CHECK(n>0);CHECK(close(fd)==0);
    fd=open("state",O_CREAT|O_EXCL|O_WRONLY,0600);CHECK(fd>=0);
    CHECK(write(fd,input,(size_t)n)==n);CHECK(close(fd)==0);
    fd=open("/work/state",O_RDONLY);CHECK(fd>=0);char state[4097]={0};CHECK(read(fd,state,sizeof state-1)==n);CHECK(close(fd)==0);CHECK(memcmp(input,state,(size_t)n)==0);
    uint64_t value=1;for(unsigned i=0;i<100000;i++)value=value*1664525+1013904223;
    printf("uid=%u gid=%u host_canary_hidden=1 root_readonly=1 workspace_bytes=8388608 workspace_inodes=64 fds_closed=1 nnp=1 caps_zero=1 state=%s checksum=%llu\n",getuid(),getgid(),state,(unsigned long long)value);fflush(stdout);
    fd=open("/work/ready",O_CREAT|O_EXCL|O_WRONLY,0600);CHECK(fd>=0);CHECK(close(fd)==0);
    if(!strcmp(argv[1],"nonzero"))return 7;
    if(!strcmp(argv[1],"timeout")||!strcmp(argv[1],"cancel-int")||!strcmp(argv[1],"cancel-term")){sleep(3);return 0;}
    if(!strcmp(argv[1],"descendant")){
        pid_t child=fork();CHECK(child>=0);if(child==0){alarm(3);for(;;)pause();}
        printf("descendant_pid=%d\n",child);fflush(stdout);return 0;
    }
    CHECK(!strcmp(argv[1],"workspace-a")||!strcmp(argv[1],"workspace-b"));return 0;
}
