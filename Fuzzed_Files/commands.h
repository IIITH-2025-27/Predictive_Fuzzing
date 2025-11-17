#ifndef CD_COMMANDS_H
#define CD_COMMANDS_H

#include <string>
#include <vector>
#include <deque>

extern std::deque<std::string> dir_history;  // Declaration of the global variable dir_history
extern std:: string old_dir;
extern std::string new_dir;

// Function declarations
void error(int flag, const std::string& err);
std::string get_cwd();
void insert_dir_history(const std::string& newpath);
void get_cd(std::vector<std::string>& list, const std::string& home_dir);
void get_ls(std::vector<std::string> &list, const std::string home_path);
void get_pinfo(const std::vector<std::string>& args, const std::string& home_dir);
bool get_search(std::vector<std::string>& list, const std::string home_dir);
void get_redirection(std::vector<std::string>& cmd);
void get_history(std::vector<std::string> &list);
void get_pwd();
void get_echo(std::vector<std::string> & list);


#endif // CD_COMMANDS_
