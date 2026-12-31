/* Fixed controlled edits for the existing user-mount profile. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <stdint.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>
#define CHECK(x) do {if(!(x)){fprintf(stderr,"fixture failure line=%d errno=%d\n",__LINE__,errno);return 90;}}while(0)
static uint64_t now(void){
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t))return 0;
    return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;
}
static int edit(const char *file,char value){
    int fd=open(file,O_WRONLY|O_NOFOLLOW);
    return fd>=0 && pwrite(fd,&value,1,0)==1 && close(fd)==0;
}
int main(int argc,char **argv){
    alarm(4);
    CHECK(argc==3 && getuid()==0 && getgid()==0);
    CHECK(prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==1);
    struct __user_cap_header_struct h={_LINUX_CAPABILITY_VERSION_3,0};
    struct __user_cap_data_struct d[2]={{0}};
    CHECK(syscall(SYS_capget,&h,d)==0);
    for(int i=0;i<2;i++)CHECK(!d[i].effective&&!d[i].permitted&&!d[i].inheritable);
    for(int fd=3;fd<256;fd++){errno=0;CHECK(fcntl(fd,F_GETFD)==-1 && errno==EBADF);}
    struct statvfs root;struct statfs w;
    CHECK(statvfs("/",&root)==0 && (root.f_flag&ST_RDONLY));
    CHECK(statfs("/work",&w)==0);
    CHECK(w.f_type==TMPFS_MAGIC || w.f_type==OVERLAYFS_SUPER_MAGIC);
    CHECK((uint64_t)w.f_blocks*(uint64_t)w.f_bsize==8388608 && w.f_files==64);
    CHECK(argv[2][0]=='/' && access(argv[2],F_OK)<0 && errno==ENOENT);
    const char *hidden[]={"/proc","/etc","/oldroot/etc","/work/upper","/work/scratch","/work/lower","/work/manifest",NULL};
    for(int i=0;hidden[i];i++)CHECK(access(hidden[i],F_OK)<0 && errno==ENOENT);
    CHECK(open("/input",O_WRONLY)<0 && errno==EROFS);
    char buf[65536];
    const char *mode=argv[1];
    int right=!strcmp(mode,"workspace-b"),again=!strcmp(mode,"again");
    int ro=!strcmp(mode,"read")||again;
    int many=!strcmp(mode,"many");
    int fail=!strcmp(mode,"nonzero")||!strcmp(mode,"timeout")||!strcmp(mode,"cancel-term");
    CHECK(ro || right || many || fail || !strcmp(mode,"workspace-a") || !strcmp(mode,"one"));
    uint64_t start=now(),count=0;
    for(int i=0;i<4;i++){
        char name[]="f00";
        name[2]+=(char)i;
        if(again&&i==1){CHECK(access(name,F_OK)<0 && errno==ENOENT);continue;}
        int fd=open(name,O_RDONLY|O_NOFOLLOW);
        CHECK(fd>=0);
        ssize_t n;
        while((n=read(fd,buf,sizeof buf))>0)count+=(uint64_t)n;
        CHECK(n==0 && close(fd)==0);
    }
    CHECK(count==(again?786432:1048576));
    int fd=open("f00",O_RDONLY|O_NOFOLLOW);
    CHECK(fd>=0 && read(fd,buf,1)==1 && close(fd)==0);
    if(again){
        CHECK(buf[0]=='X' && access("result/value",R_OK)==0);
    }else if(!ro){
        CHECK(edit("f00",right?'Y':'X'));
        if(many){CHECK(edit("f01",'X')&&edit("f02",'X')&&edit("f03",'X'));}
        if(right||fail||!strcmp(mode,"workspace-a")){
            CHECK(unlink("f01")==0 && access("f01",F_OK)<0 && errno==ENOENT);
            CHECK(rmdir("empty")==0 && access("empty",F_OK)<0 && errno==ENOENT);
            CHECK(mkdir("result",0700)==0);
            CHECK((fd=open("result/value",O_WRONLY|O_CREAT|O_EXCL,0600))>=0);
            CHECK(write(fd,right?"beta":"alpha",right?4:5)==(right?4:5) && close(fd)==0);
        }
    }
    uint64_t stop=now();
    CHECK(start && stop>start);
    printf("uid=0 gid=0 host_canary_hidden=1 root_readonly=1 workspace_bytes=8388608 workspace_inodes=64 fds_closed=1 nnp=1 caps_zero=1 state=%s fs=%s op_ns=%llu read_bytes=%llu\n",
        right?"beta":"alpha",w.f_type==TMPFS_MAGIC?"tmpfs":"overlay",
        (unsigned long long)(stop-start),(unsigned long long)count);
    CHECK(fflush(stdout)==0);
    if(!strcmp(mode,"nonzero"))return 7;
    if(!strcmp(mode,"timeout")||!strcmp(mode,"cancel-term")){
        CHECK((fd=open("ready",O_CREAT|O_EXCL|O_WRONLY,0600))>=0 && close(fd)==0);
        sleep(3);
    }
    return 0;
}
