#define _DEFAULT_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static uint64_t cpu(void) {
    uint64_t x=UINT64_C(0x123456789abcdef);
    for (unsigned i=0;i<100000000;i++) x=x*UINT64_C(6364136223846793005)+UINT64_C(1442695040888963407);
    return x;
}
static unsigned long memory(size_t bytes) {
    volatile unsigned char *p=malloc(bytes);
    if (!p) {perror("malloc");exit(3);}
    unsigned long sum=0;
    for(size_t i=0;i<bytes;i+=4096){p[i]=(unsigned char)(i/4096);sum+=p[i];}
    free((void*)p);return sum;
}
static void membership(char *out,size_t size) {
    FILE *f=fopen("/proc/self/cgroup","r");
    if(!f || !fgets(out,(int)size,f)){perror("cgroup read");exit(3);}fclose(f);
}
int main(int argc,char **argv) {
    if(argc!=2)return 2;
    alarm(4); /* Independent fixture bound, inherited workload timeout is separate. */
    if(!strcmp(argv[1],"cpu"))printf("checksum=%" PRIu64 "\n",cpu());
    else if(!strcmp(argv[1],"memory-low"))printf("bytes=8388608 sum=%lu\n",memory(8*1024*1024));
    else if(!strcmp(argv[1],"memory-over"))printf("bytes=100663296 sum=%lu\n",memory(96*1024*1024));
    else if(!strcmp(argv[1],"combined"))printf("checksum=%" PRIu64 " bytes=8388608 sum=%lu\n",cpu(),memory(8*1024*1024));
    else if(!strcmp(argv[1],"pids")) {
        int gate[2];if(pipe(gate)){perror("pipe");return 3;}
        pid_t children[24];int count=0,rejected=0;
        for(int i=0;i<24;i++) {
            pid_t p=fork();
            if(p<0){if(errno==EAGAIN){rejected++;continue;}perror("fork");break;}
            if(!p){close(gate[1]);alarm(3);char token;ssize_t n;do{n=read(gate[0],&token,1);}while(n<0 && errno==EINTR);_exit(n==0?0:4);}
            children[count++]=p;
        }
        close(gate[0]);close(gate[1]);int bad=0;
        for(int i=0;i<count;i++){int status;pid_t r;do{r=waitpid(children[i],&status,0);}while(r<0&&errno==EINTR);if(r!=children[i]||!WIFEXITED(status)||WEXITSTATUS(status))bad++;}
        printf("attempts=24 created=%d rejected=%d reaped=%d bad=%d\n",count,rejected,count,bad);if(bad)return 4;
    } else if(!strcmp(argv[1],"descendant")) {
        int channel[2];if(pipe(channel))return 3;
        pid_t child=fork();if(child<0)return 3;
        if(child==0){close(channel[0]);alarm(3);char mine[512];membership(mine,sizeof mine);size_t n=strlen(mine);if(write(channel[1],mine,n)!=(ssize_t)n)_exit(4);close(channel[1]);for(;;)pause();}
        close(channel[1]);char mine[512],theirs[512];membership(mine,sizeof mine);ssize_t n=read(channel[0],theirs,sizeof theirs-1);close(channel[0]);if(n<=0)return 3;theirs[n]=0;
        printf("descendant_pid=%ld descendant_membership_match=%d\n",(long)child,!strcmp(mine,theirs));
        /* Normal leader exit intentionally leaves the owned group member for M1 cleanup. */
    } else return 2;
    char cg[512];membership(cg,sizeof cg);cg[strcspn(cg,"\n")]=0;printf("cgroup=%s\n",cg);
    struct rusage usage;if(getrusage(RUSAGE_SELF,&usage))return 3;
    printf("user_us=%ld system_us=%ld\n",usage.ru_utime.tv_sec*1000000+usage.ru_utime.tv_usec,usage.ru_stime.tv_sec*1000000+usage.ru_stime.tv_usec);
    return fflush(stdout)?3:0;
}
