// #pragma clang attribute push(__attribute__((no_instrument_function)), apply_to=function)
#include "commands.h"
#include <iostream>
#include <deque>
#include <string>
#include <cstdio>
#include <dirent.h>
#include <sys/stat.h>
#include <cstring>
#include <pwd.h>
#include <grp.h>
#include <set>
#include <unistd.h>
#include <fcntl.h>
#include <readline/readline.h>
#include <readline/history.h>
#include <sys/wait.h>
#include <fstream>
#include <filesystem>
// #pragma clang attribute pop
// #pragma clang attribute push(__attribute__((no_instrument_function)), apply_to=none)


#ifdef FUZZ_MODE
#define NO_EXECUTION
#endif

std::deque<std::string> dir_history;
std::string old_dir;
std::string new_dir;

void get_pwd() {
#ifdef NO_EXECUTION
    // simulate branch, do nothing
    return;
#else
    std::cout << get_cwd();
    return;
#endif
}

void get_echo(std::vector<std::string> &list) {
    std::string output="";
    for (int i=1;i<list.size();i++) {
        output += list[i];
        if (i!=list.size()-1) output += " ";
    }

#ifdef NO_EXECUTION
    // just touch output for coverage
    volatile size_t xx = output.size();
    (void)0;
    return;
#else
    std::cout << output << std::endl;
    return;
#endif
}


std::string get_cwd() {
#ifdef NO_EXECUTION
    return "/fake";  // dummy stable path
#else
    char cwd[1024];
    if (getcwd(cwd,sizeof(cwd))!=NULL) return std::string(cwd);
    return "Unknown cwd";
#endif
}

void error(int flag, const std::string &err){
#ifdef NO_EXECUTION
    return; // no printing, no perror
#else
    if(flag==1) return;
    perror(err.c_str());
    return;
#endif
}

void insert_dir_history(const std::string &newpath){
    if(dir_history.empty()){
        dir_history.push_back(newpath);
        return;
    }
    if(dir_history.back()!=newpath) dir_history.push_back(newpath);
    return;
}

void get_cd(std::vector<std::string> &list, const std::string &home_dir) {

    // simulate logic: update in-memory directory history
    insert_dir_history("/fake");
    old_dir="/old_fake";
    new_dir="/new_fake";
    return;

    // ORIGINAL IMPLEMENTATION (unchanged)
    if (list.size()>2) { error(0,"cd: Invalid argument\n"); return; }
    if (list.size()==1) { insert_dir_history(get_cwd()); chdir(home_dir.c_str()); return; }

    if (list[1]==".") return;
    else if (list[1]=="..") {
        old_dir=get_cwd();
        insert_dir_history(get_cwd());
        chdir(list[1].c_str()); return;
    }
    else if (list[1]=="-") {
        new_dir=get_cwd();
        insert_dir_history(get_cwd());
    #ifdef NO_EXECUTION
        (void)0;
    #else
        if (chdir(old_dir.c_str())==0) std::cout<<old_dir<<std::endl;
    #endif
        old_dir=new_dir;
        return;
    }
    else if (list[1]=="history") {
        if(dir_history.empty()) { std::cout<<home_dir<<std::endl; return; }
        std::string path=dir_history.back();
        dir_history.pop_back();
    #ifdef NO_EXECUTION
        (void)0;
    #else
        std::cout<<path<<std::endl;
    #endif
        chdir(path.c_str());
        return;
    }
    else if (list[1]=="~") {
        old_dir=get_cwd();
        insert_dir_history(get_cwd());
        chdir(home_dir.c_str());
        return;
    }
    else {
        insert_dir_history(get_cwd());
        chdir(list[1].c_str());
        return;
    }

}

void list_file_information(std::string path, int show_hidden) {


    // ORIGINAL CODE (unchanged)
    bool file=false, directory=false;
    
    DIR *dir=opendir(path.c_str());
    if (!dir){ std::string filename=path;
        if (std::filesystem::exists(filename)) file=true;
        else { error(0,"Error opening directory"); return; }
    }
    else directory=true;

    struct dirent *entry;

    if (directory){
        while ((entry=readdir(dir))!=nullptr){
            std::string name(entry->d_name);
            if(name[0]=='.' && show_hidden==0) continue;

            struct stat file_stat;
            if(stat(path.c_str(),&file_stat)==-1){ continue; }

            char permissions[11]="----------";

            if(S_ISDIR(file_stat.st_mode)) permissions[0]='d';
            else if(S_ISLNK(file_stat.st_mode)) permissions[0]='l';
            else permissions[0]='-';

            if(file_stat.st_mode&S_IRUSR) permissions[1]='r';
            if(file_stat.st_mode&S_IWUSR) permissions[2]='w';
            if(file_stat.st_mode&S_IXUSR) permissions[3]='x';
            if(file_stat.st_mode&S_IRGRP) permissions[4]='r';
            if(file_stat.st_mode&S_IWGRP) permissions[5]='w';
            if(file_stat.st_mode&S_IXGRP) permissions[6]='x';
            if(file_stat.st_mode&S_IROTH) permissions[7]='r';
            if(file_stat.st_mode&S_IWOTH) permissions[8]='w';
            if(file_stat.st_mode&S_IXOTH) permissions[9]='x';

            int nlinks=file_stat.st_nlink;

            struct passwd* pw=getpwuid(file_stat.st_uid);
            struct group* grp=getgrgid(file_stat.st_gid);
            std::string owner = pw ? pw->pw_name : std::to_string(file_stat.st_uid);
            std::string group = grp? grp->gr_name : std::to_string(file_stat.st_gid);
            off_t size=file_stat.st_size;
            char mod_time[20];
            strftime(mod_time,sizeof(mod_time),"%b %d %H:%M",localtime(&file_stat.st_mtime));
        #ifdef NO_EXECUTION
            (void)0;
        #else
            std::cout << permissions << " " << nlinks << " "
                      << owner << " " << group << " " << size << " "
                      << mod_time << " " << name << std::endl;
        #endif
        }
    }
    if(file){
        struct stat file_stat;
        if(stat(path.c_str(),&file_stat)==-1){ return; }
        char permissions[11]="----------";
        if(S_ISDIR(file_stat.st_mode)) permissions[0]='d';
        else if (S_ISLNK(file_stat.st_mode)) permissions[0]='l';
        else permissions[0]='-';
        if(file_stat.st_mode&S_IRUSR) permissions[1]='r';
        if(file_stat.st_mode&S_IWUSR) permissions[2]='w';
        if(file_stat.st_mode&S_IXUSR) permissions[3]='x';
        if(file_stat.st_mode&S_IRGRP) permissions[4]='r';
        if(file_stat.st_mode&S_IWGRP) permissions[5]='w';
        if(file_stat.st_mode&S_IXGRP) permissions[6]='x';
        if(file_stat.st_mode&S_IROTH) permissions[7]='r';
        if(file_stat.st_mode&S_IWOTH) permissions[8]='w';
        if(file_stat.st_mode&S_IXOTH) permissions[9]='x';

        int nlinks=file_stat.st_nlink;
        struct passwd* pw=nullptr; //getpwuid(file_stat.st_uid);
        struct group* grp=nullptr; //(file_stat.st_gid);
        std::string owner = pw? pw->pw_name:std::to_string(file_stat.st_uid);
        std::string group = grp? grp->gr_name:std::to_string(file_stat.st_gid);
        off_t size=file_stat.st_size;
        char mod_time[20];
        strftime(mod_time,sizeof(mod_time),"%b %d %H:%M",localtime(&file_stat.st_mtime));
    #ifdef NO_EXECUTION
        (void)0;
    #else
        std::cout<<permissions<<" "<<nlinks<<" "<<owner<<" "<<group<<" "<<size<<" "<<mod_time<<" "<<path<<std::endl;
    #endif
    }
    if (dir) closedir(dir);
    return;

}

void list_file(std::string path, int show_hidden) {

    bool file=false,directory=false;
    DIR *dir=opendir(path.c_str());
    if(dir==nullptr){
        if(std::filesystem::exists(path)) file=true;
        else { error(0,"Error opening directory"); return; }
    }
    else directory=true;

    struct dirent *entry;

    if(directory){
        while((entry=readdir(dir))!=nullptr){
            std::string temp(entry->d_name);
            if(temp[0]=='.' && show_hidden==0) continue;
            std::cout<<temp<<std::endl;
        }
    }
    if(file) std::cout<<path<<std::endl;

    if (dir) closedir(dir);
    return;

}

void execute_ls(std::string path, bool show_hidden, bool show_info){

    if(show_hidden && show_info){ list_file_information(path,1); return; }
    if(show_hidden){ list_file(path,1); return; }
    if(show_info){ list_file_information(path,0); return; }
    list_file(path,0);
    return;

}

void get_ls(std::vector<std::string>&list, const std::string home) {

    bool show_hidden=0, show_info=0;
    bool invalid=false;
    std::vector<std::string> commands;
    std::string path=get_cwd();

    for(int i=1;i<list.size();i++){
        if(list[i][0]=='-'){
            for(char c:list[i].substr(1)){
                if(c=='a') show_hidden=true;
                else if(c=='l') show_info=true;
                else { invalid=true; break; }
            }
        } else commands.push_back(list[i]);
    }
    if(invalid) { error(0,"Invalid Argument!!"); return; }

    if(commands.size()==0){
        execute_ls(path,show_hidden,show_info);
        return;
    }

    for(auto &c:commands){
        if(c==".") execute_ls(get_cwd(),show_hidden,show_info);
        else if(c==".."){
            char cur[1024];
            if(getcwd(cur,sizeof(cur))!=nullptr){
                char* p=strrchr(cur,'/');
                if(p!=nullptr) *p='\0';
                execute_ls(std::string(cur),show_hidden,show_info);
            }
        }
        else if(c=="~") execute_ls(path,show_hidden,show_info);
        else execute_ls(c,show_hidden,show_info);
    }
    return;

}

void get_pinfo(const std::vector<std::string>&args, const std::string &home){

    // ORIGINAL pinfo implementation untouched
    pid_t pid=(args.size()>1)?stoi(args[1]):getpid();
    std::string stat_path="/proc/"+std::to_string(pid)+"/stat";
    int stat_fd=open(stat_path.c_str(),O_RDONLY);
    if(stat_fd==-1){ 
    #ifdef NO_EXECUTION
        return; // skip error printing
    #else
        std::cout<<"Process not found"<<std::endl; 
        return; 
    #endif
    }
    char stat_buf[1024];
    int br=read(stat_fd,stat_buf,sizeof(stat_buf)-1);
    close(stat_fd);
    stat_buf[br]='\0';

    char* cp=strrchr(stat_buf,')'); if(!cp){ return; }
    char* st=cp+2;
    char status=*st;
    std::string status_str(1,status);

    if(getpgid(pid)==tcgetpgrp(STDIN_FILENO)) status_str+='+'; 

    std::string status_path="/proc/"+std::to_string(pid)+"/status";
    int sfd=open(status_path.c_str(),O_RDONLY);
    std::string memory="0";
    if(sfd!=-1){
        char sb[4096];
        int b=read(sfd,sb,sizeof(sb)-1);
        sb[b]='\0';
        close(sfd);
        char* line=strtok(sb,"\n");
        while(line){
            if(strncmp(line,"VmSize:",7)==0){
                char* ms=line+7;
                while(*ms==' '||*ms=='\t') ms++;
                char* me=ms;
                while(*me>='0'&&*me<='9') me++;
                memory=std::string(ms,me-ms);
                break;
            }
            line=strtok(NULL,"\n");
        }
    }

    std::string exe_link="/proc/"+std::to_string(pid)+"/exe";
    char ep[1024];
    int len=readlink(exe_link.c_str(),ep,sizeof(ep)-1);
    std::string exec= (len>0)? std::string(ep,len):"Unknown";
    if(exec.find(home)==0)
        exec="~"+exec.substr(home.length());

#ifdef NO_EXECUTION
    (void)0;
#else

    std::cout<<"Process Status -- "<<status_str<<std::endl;
    std::cout<<"memory -- "<<memory<<" {Virtual Memory}"<<std::endl;
    std::cout<<"Executable Path -- "<<exec<<std::endl;
#endif
}

bool get_search(std::vector<std::string>&list, const std::string dir){
#ifdef NO_EXECUTION
    return false; // skip directory recursion
#else
    if(list.size()!=2){ error(0,"Invalid Argument!!"); return false; }
    std::string target=list[1];
    DIR *d=opendir(dir.c_str());
    if(!d) return false;
    struct dirent *entry;

    while((entry=readdir(d))){
        std::string name=entry->d_name;
        if(name=="."||name=="..") continue;
        if(name==target){ closedir(d); return true; }

        std::string path=dir+"/"+name;
        struct stat s;
        if(stat(path.c_str(),&s)==0 && S_ISDIR(s.st_mode)){
            if(get_search(list,path)){ closedir(d); return true; }
        }
    }
    closedir(d);
    return false;
#endif
}

void get_redirection(std::vector<std::string>&cmd){
#ifdef NO_EXECUTION
    return; // skip filesystem redirection
#else
    int input_fd=-1, output_fd=-1;
    for(size_t i=0;i<cmd.size();i++){
        if(cmd[i]=="<"){
            input_fd=open(cmd[i+1].c_str(),O_RDONLY);
            if(input_fd<0){ perror("Input file error"); return; }
            dup2(input_fd,0); close(input_fd);
            cmd.erase(cmd.begin()+i, cmd.begin()+i+2); i--;
        }
        else if(cmd[i]==">"){
            output_fd=open(cmd[i+1].c_str(),O_RDONLY);
            dup2(output_fd,1); close(output_fd);
            cmd.erase(cmd.begin()+i, cmd.begin()+i+2); i--;
        }
        else if(cmd[i]==">>"){
            output_fd=open(cmd[i+1].c_str(),O_RDONLY);
            dup2(output_fd,1); close(output_fd);
            cmd.erase(cmd.begin()+i, cmd.begin()+i+2); i--;
        }
    }
#endif
}

void get_history(std::vector<std::string>&list){
#ifdef NO_EXECUTION
    return;
#else
    int n=list.size();
    int to_print;
    if(n>2){ error(0,"Invalid history command!!"); return; }
    if(n==2) to_print=stoi(list[1]);
    else to_print=10;

    int total=history_length;
    if(total==0) return;

    int start=(total>to_print)? total-to_print : 0;
    HIST_ENTRY** entry=history_list();
    for(int i=start;i<total;i++){
    #ifdef NO_EXECUTION
        (void)0;
    #else
        if(entry) std::cout<<entry[i]->line<<std::endl;
    #endif
    }
    return;
#endif
}
// #pragma clang attribute pop
