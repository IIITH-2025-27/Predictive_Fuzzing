// g++ shell.cpp cd.cpp -lreadline | gpp command to run execute the file
#include <iostream>
#include <pwd.h>
#include <unistd.h>
#include <string>
#include <unistd.h>
#include <limits.h>
#include <algorithm>
#include <vector>
#include <sstream>
#include <cctype>
#include <cstring>
#include <termios.h>
#include <cstdio>
#include <deque>
#include "commands.h"
#include <readline/readline.h>
#include <readline/history.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <csignal>
#include <sys/types.h>
#include <fstream>
#include <filesystem>
#include <sys/resource.h>
using namespace std;

#ifdef FUZZ_MODE
#define NO_EXECUTION /* used by commands.cpp to stub heavy ops */
#endif

pid_t shellPID; // saves the pid of custom shell
pid_t fgPid = 0;
string previous_directory; // saves previous directory

static string root_dir; // saves the home dir of current shell

// custom commands implemented in this shell
static vector<string> commands = {"cwd", "pwd", "echo", "ls", "pinfo", "search", "history"};

/// @brief trims the leading and trailing spaces from a word
/// @param string takes a string whose leading and trailing spaces need to be trimmed
/// @return returns the trimmed string
string trim(const string &s)
{
    string result = s;
    // trims the leading spaces
    result.erase(result.begin(), find_if(result.begin(), result.end(), [](unsigned char ch)
                                         { return !std::isspace(ch); }));

    // trims the trailing spaces
    result.erase(find_if(result.rbegin(), result.rend(), [](unsigned char ch)
                         { return !std::isspace(ch); })
                     .base(),
                 result.end());
    return result;
}

/// @brief finds the username of the user
/// @return return the username of the user
string get_username()
{
    struct passwd *pw = getpwuid(getuid());
    if (pw)
        return string(pw->pw_name);
#ifdef NO_EXECUTION
    (void)0;
#else
    cerr << "Unable to get username";
#endif
    return "username";
}


/// @brief splits the string on the basis of given delimiter
/// @param input the string which needed to be split
/// @param delim the delimiter
/// @return returns a vector splitted by the given delimiter
vector<string> split_string(const string &input, const char delim)
{
    stringstream stream(input);
    vector<string> tokens;
    string token;

    while (getline(stream, token, delim))
        tokens.push_back(trim(token)); // trims the spaces
    return tokens;
}


/// @brief finds the host name of the system
/// @return returns the hostname
string get_hostname()
{
    char buf[1024];
    if (gethostname(buf, sizeof(buf)) == 0)
        return string(buf);
    cerr << "Unable to get hostname";
    return "unknown-host";
}


/// @brief prints the initial prompt in the shell
/// @return returns nothing
string print_info()
{
    string username = get_username();
    string hostname = get_hostname();
    string cwd = get_cwd();
    // cout <<"cwd" << cwd << endl;     //for debugging
    // cout << root_dir<< endl;

    if (cwd == root_dir)
    {
        cwd = "~";
    }
    else if (cwd.find(root_dir + "/") == 0)
    {
        cwd.replace(0, root_dir.size(), "~");
    }

    string information = "<" + username + "@" + hostname + ":" + cwd + "> ";
    // write(STDOUT_FILENO, information.c_str(), information.size());
    // cout << information;
    return information;
}


void sigchld_handler(int signum)
{
    // Use a loop with WNOHANG to clean up all terminated children
    while (waitpid(-1, NULL, WNOHANG) > 0)
        ;
}

/// @brief handler for ctrl C
/// @param signum takes SIGINT as input
void sigint_handler(int signum)
{
    if (fgPid != 0)
    {
        kill(-fgPid, SIGINT); // send to entire foreground group
        cout << endl;
    }
    else
    {
        cout << endl;
        cout << print_info();
        cout.flush();
    }
}


/// @brief // handler for ctrl z
/// @param signum takes SIGTSTP as input
void sigtstp_handler(int signum)
{
    if (fgPid != 0)
    {
        // First try to suspend the process group
        kill(-fgPid, SIGTSTP);
        printf("\n[%d]+ Stopped\n", fgPid);
        fgPid = 0;
        // Give control back to shell immediately
        tcsetpgrp(STDIN_FILENO, shellPID);
        rl_forced_update_display();
    }
}

/// @brief checks whether the given command is a custom made command
/// @param cmd takes the command which needed to be checked
/// @return returns a bool telling whether the command is custom or not
bool is_custom_command(const string &cmd)
{
    return (cmd == "pwd" || cmd == "cd" || cmd == "echo" || cmd == "ls" || cmd == "pinfo" 
        || cmd == "search" || cmd == "history");
}


// linked list like structure to store the pipe sepetated commands
struct command
{
    command *prev;   // pointer to previous command (in a pipeline/list)
    command *next;   // pointer to next command
    std::string cmd; // the command name (e.g. "ls")
    std::string argument;
    std::string input_file;
    std::string output_file;

    // Constructor for full chain
    command(command *prev1, command *next1, const std::string &cmd1)
        : prev(prev1), next(next1), cmd(cmd1), argument(""), input_file(""), output_file("") {}

    // Constructor for just command name
    command(const std::string &cmd1)
        : prev(nullptr), next(nullptr), cmd(cmd1), argument(""), input_file(""), output_file("") {}
};


void execute_custom(vector<string> &cmd_args, const string &root_dir)
{
    // vector<string> cmd_args;
    // cmd_args = split_string(head->cmd, ' ');
    // cout << cmd_args[1]<< endl;      //for debugging
    string cmd = cmd_args[0];
    // cout << cmd;

    if (cmd == "pwd") // for getting present working dir
    {
        get_pwd();
        return;
    }
    else if (cmd == "cd")
    {
        get_cd(cmd_args, root_dir); // get current directory
        return;
    }
    else if (cmd == "echo")
    {
        get_echo(cmd_args); // echos the given string
        return;
    }
    else if (cmd == "ls")
    {
        get_ls(cmd_args, root_dir); // implements the ls
        return;
    }
    else if (cmd == "pinfo")
    {
        get_pinfo(cmd_args, get_cwd()); // implements pinfo
        return;
    }
    else if (cmd == "search")
    {
        cout << (get_search(cmd_args, get_cwd()) ? "True" : "False"); // implements search
        return;
    }
    else if (cmd == "history") // implements the history
    {
        get_history(cmd_args);
        return;
    }
}

/// @brief splits the given string on the basis of space
/// @param input takes a input string
/// @return returns the vector of space splitted string
std::vector<std::string> space_parse_with_quotes(const std::string &input)
{
    std::vector<std::string> tokens;
    std::stringstream ss(input);
    std::string token;

    while (ss >> token)
    {
        // Case 1: token starts and ends with the same quote
        if ((token.size() >= 2) &&
            ((token.front() == '"' && token.back() == '"') ||
             (token.front() == '\'' && token.back() == '\'')))
        {
            // Remove surrounding quotes
            token = token.substr(1, token.size() - 2);
        }
        // Case 2: starts with a quote but doesn't end with it
        else if (token.front() == '"' || token.front() == '\'')
        {
            char quote_char = token.front();
            std::string quoted_content = token.substr(1); // remove opening quote
            std::string next_token;

            while (ss >> next_token)
            {
                if (!next_token.empty() && next_token.back() == quote_char)
                {
                    // Found closing quote
                    quoted_content += " " + next_token.substr(0, next_token.size() - 1);
                    break;
                }
                else
                {
                    quoted_content += " " + next_token;
                }
            }
            token = quoted_content;
        }

        tokens.push_back(token);
    }

    return tokens;
}

/// @brief executes a single command given
/// @param cmd_node takes the struct command node
/// @param root_dir takes home dir of the shell
void execute_single_command(command *cmd_node, const string &root_dir)
{
    string command = cmd_node->cmd;
    // space split the command string
    vector<string> cmd_args = space_parse_with_quotes(cmd_node->cmd);
    string cmd = cmd_args[0]; // stores the command
    bool back = false;
    string input = cmd_node->cmd;
    for (size_t i = 0; i < cmd_args.size(); i++)
    {
        if (cmd_args[i] == "&")
        {
            back = true;
            cmd_args.erase(cmd_args.begin() + i); // remove the "&"
            break;
        }
    }
    bool has_redirection = false;
    for (const auto &word : cmd_args)
    {
        // finds whether there is redirection in the command or not
        if (word == "<" || word == ">" || word == ">>")
        {
            has_redirection = true;
            break;
        }
    }
    if (is_custom_command(cmd))
    {
        if (has_redirection)
        {
            // Custom command with redirection - fork a child
            pid_t pid = fork();
            if (pid == 0)
            {
                // --- CHILD ---
                setpgid(0, 0); // put child in its own process group
                signal(SIGINT, SIG_DFL);
                signal(SIGTSTP, SIG_DFL);
                signal(SIGQUIT, SIG_DFL);

                // Child process - apply redirection then execute custom command
                get_redirection(cmd_args);
                execute_custom(cmd_args, root_dir);
                exit(0); // Exit child after custom command
            }
            else if (pid > 0)
            {
                // --- PARENT (shell) ---
                setpgid(pid, pid); // ensure child is in its own process group

                if (!back)
                {
                    // Foreground process
                    fgPid = pid;                  // track the foreground child
                    tcsetpgrp(STDIN_FILENO, pid); // give terminal control to child

                    int status = 0;
                    // Wait for foreground process (including stopped ones)
                    waitpid(pid, &status, WUNTRACED); // WUNTRACED catches Ctrl+Z suspensions

                    // Restore terminal control to shell
                    tcsetpgrp(STDIN_FILENO, shellPID); // give terminal back to shell
                    fgPid = 0;                         // reset foreground PID

                    if (WIFEXITED(status))
                    {
                        cout << endl;
                    }
                    else if (WIFSTOPPED(status))
                    {
                        // properly handle suspended process
                        printf("\n[%d]+ Stopped\n", pid);
                    }
                }
                else
                {
                    // Background process
                    cout << "[" << pid << "] running in background" << endl;
                }
            }
            else
            {
                perror("fork failed");
                exit(1);
            }
        }
        else
        {
            // No redirection - execute custom command directly in parent
            execute_custom(cmd_args, root_dir);
        }
    }
    else
    {
        // External command
        pid_t pid = fork();
        if (pid == 0)
        {
            // --- CHILD ---
            setpgid(0, 0); // put child in its own process group
            signal(SIGINT, SIG_DFL);
            signal(SIGTSTP, SIG_DFL);
            signal(SIGQUIT, SIG_DFL);

            if (has_redirection)
            {
                get_redirection(cmd_args);
            }

            // Build execvp args
            vector<char *> c_args;
            for (const auto &arg : cmd_args)
            {
                c_args.push_back(const_cast<char *>(arg.c_str())); // converts string to char*
            }
            c_args.push_back(nullptr);
        #ifdef NO_EXECUTION
            (void)0;

        #else
            execvp(c_args[0], c_args.data());
            perror("execvp failed"); // better error message
            exit(1);
        #endif
        }
        else if (pid > 0)
        {
            // --- PARENT (shell) ---
            setpgid(pid, pid); // make sure child is its own group

            if (!back)
            {
                // Foreground process
                fgPid = pid;                  // track foreground child
                tcsetpgrp(STDIN_FILENO, pid); // give terminal control to child

                int status = 0;
                waitpid(pid, &status, WUNTRACED); // wait for exit OR Ctrl+Z stop

                // Restore shell as foreground
                tcsetpgrp(STDIN_FILENO, shellPID); // return terminal to shell
                fgPid = 0;                         // reset foreground pid

                if (WIFEXITED(status))
                {
                    cout << endl;
                }
                else if (WIFSTOPPED(status))
                {
                    printf("\n[%d]+ Stopped\n", pid); // handle Ctrl+Z suspension
                }
            }
            else
            {
                // Background process
                cout << "[" << pid << "] running in background" << endl;
            }
        }
        else
        {
            perror("fork failed");
            exit(1);
        }
    }
    return;
}

// Count commands in pipeline
int count_commands(command *head)
{
    int count = 0;
    command *current = head;
    while (current)
    {
        count++;
        current = current->next;
    }
    return count;
}

/// @brief executes the pipeline
/// @param head takes the head of linkedlist
/// @param root_dir takes the home directory shell
void execute_pipeline(command *head, const string &root_dir)
{
    if (!head)
        return;

    // If only one command, no pipes needed
    if (!head->next)
    {
        execute_single_command(head, root_dir); // executes the single command
        return;
    }

    int num_commands = count_commands(head);

    // Create pipes: we need (num_commands - 1) pipes
    vector<int[2]> pipes(num_commands - 1);
    for (int i = 0; i < num_commands - 1; i++)
    {
        if (pipe(pipes[i]) == -1)
        {
            perror("pipe creation failed");
            return;
        }
    }

    vector<pid_t> pids(num_commands);
    command *current = head;

    bool back = false;
    command *temp_current = head;
    while (temp_current != nullptr)
    {
        vector<string> temp_args = space_parse_with_quotes(temp_current->cmd);
        for (const auto &arg : temp_args)
        {
            if (arg == "&")
            {
                back = true;
                break;
            }
        }
        if (back)
            break;
        temp_current = temp_current->next;
    }

    // Create child processes for each command
    for (int i = 0; i < num_commands; i++)
    {

        vector<string> cmd_args = space_parse_with_quotes(current->cmd);

        if (cmd_args.empty())
        {
            cerr << "Empty command in pipeline" << endl;
            // current = current->next;
            // continue;
            continue;
        }
        string cmd = cmd_args[0];
        bool is_custom = is_custom_command(cmd);

        // cout << "DEBUG: Executing command: " << cmd << " with " << cmd_args.size() << " args" << endl;

        // Remove '&' from individual command arguments
        for (size_t j = 0; j < cmd_args.size(); j++)
        {
            if (cmd_args[j] == "&")
            {
                cmd_args.erase(cmd_args.begin() + j);
                break;
            }
        }

        pids[i] = fork();

        if (pids[i] == -1)
        {
            perror("fork failed");
            // Clean up pipes
            for (int j = 0; j < num_commands - 1; j++)
            {
                close(pipes[j][0]);
                close(pipes[j][1]);
            }
            return;
        }

        if (pids[i] == 0)
        {
            // --- CHILD PROCESS ---
            if (i == 0)
            {
                setpgid(0, 0); //  first child becomes group leader
            }
            else
            {
                setpgid(0, pids[0]); //  all others join same group
            }
            signal(SIGINT, SIG_DFL);
            signal(SIGTSTP, SIG_DFL);
            signal(SIGQUIT, SIG_DFL);

            // Set up input redirection (except for first command)
            if (i > 0)
            {
                dup2(pipes[i - 1][0], STDIN_FILENO);
            }

            // Set up output redirection (except for last command)
            if (i < num_commands - 1)
            {
                dup2(pipes[i][1], STDOUT_FILENO);
            }

            // Close ALL pipe file descriptors in child
            for (int j = 0; j < num_commands - 1; j++)
            {
                close(pipes[j][0]);
                close(pipes[j][1]);
            }

            // Handle redirection if any
            bool flag = false;
            for (const auto &word : cmd_args)
            {
                if (word == "<" || word == ">" || word == ">>")
                {
                    flag = true;
                    break;
                }
            }
            if (flag)
            {
                get_redirection(cmd_args);
            }

            if (cmd_args.empty())
            {
                cerr << "ERROR: No command to execute!" << endl;
                exit(1);
            }

            if (is_custom)
            {
                execute_custom(cmd_args, root_dir);
                exit(0);
            }
            else
            {
                vector<char *> c_args;
                for (const auto &arg : cmd_args)
                {
                    c_args.push_back(const_cast<char *>(arg.c_str()));
                }
                c_args.push_back(nullptr);
            #ifdef NO_EXECUTION
                (void)0;

            #else
                execvp(c_args[0], c_args.data());
                perror("execvp failed");
                exit(0);
            #endif
            }
        }
        else
        {
            // --- PARENT (shell) ---
            if (i == 0)
            {
                setpgid(pids[i], pids[i]);        //  first child sets group
                fgPid = pids[i];                  //  track foreground pipeline leader
                tcsetpgrp(STDIN_FILENO, pids[i]); //  give terminal to pipeline
            }
            else
            {
                setpgid(pids[i], pids[0]); //  others join same group
            }
        }

        current = current->next;
    }

    // PARENT PROCESS: close all pipe file descriptors
    for (int i = 0; i < num_commands - 1; i++)
    {
        close(pipes[i][0]);
        close(pipes[i][1]);
    }

    if (!back)
    {
        if (num_commands > 0)
        {
            setpgid(pids[0], pids[0]);
            for (int i = 1; i < num_commands; i++)
            {
                setpgid(pids[i], pids[0]);
            }
            tcsetpgrp(STDIN_FILENO, pids[0]);
        }

        fgPid = pids[0]; //  CHANGED: pipeline leader is foreground

        int status = 0;
        for (int i = 0; i < num_commands; i++)
        {
            waitpid(pids[i], &status, WUNTRACED);
            if (WIFSTOPPED(status))
            {
                printf("\n[%d]+ Stopped\n", pids[i]);
            }
        }

        tcsetpgrp(STDIN_FILENO, shellPID);

        fgPid = 0; // CHANGED: reset when done

        if (WIFEXITED(status))
            cout << endl;
        else if (WIFSTOPPED(status))
            printf("\n[Pipeline stopped]\n");
    }

    else
    {
        // BACKGROUND MODE: Don't wait, let processes run independently
        cout << "Pipeline running in background with PIDs: ";
        for (int i = 0; i < num_commands; i++)
        {
            cout << pids[i];
            if (i < num_commands - 1)
                cout << ", ";
        }
        // cout << endl;
    }
    return;
}

// Memory cleanup function
void cleanup_command_list(command *head)
{
    command *current = head;
    while (current)
    {
        command *next = current->next;
        delete current;
        current = next;
    }
    return;
}

/// @brief executes the given command
/// @param pipe_commands takes pipe seperated commands
/// @param root_dir takes the home dir of the shell
void execute_command(vector<command *> &pipe_commands, const string &root_dir)
{
    for (command *cmd_list : pipe_commands)
    {
        // cout << "DEBUG: " << cmd_list->cmd << " under execution" << endl;
        execute_pipeline(cmd_list, root_dir);

        // MEMORY MANAGEMENT: Clean up after execution
        cleanup_command_list(cmd_list);
    }

    // Clear the vector since all commands are deleted
    pipe_commands.clear();
    return;
}

/// @brief get the input in correct format from the readline function
/// @param input takes a input string
void get_input(string input)
{
    vector<string> semicolon_split; // semicolon splitted commands are stored
    vector<string> pipe_split;      // pipe splitted commands are stored
    vector<command *> pipe_commands;

    semicolon_split = split_string(input, ';');

    command *head = nullptr;
    command *curr = nullptr;
    // command* temp = nullptr;
    for (int j = 0; j < semicolon_split.size(); j++)
    {
        head = nullptr; //
        curr = nullptr; //
        pipe_split = split_string(semicolon_split[j], '|');
        for (int i = 0; i < pipe_split.size(); i++)
        {
            if (pipe_split[i].empty())
            {
                cerr << "Command can't be empty";
                return;
            }
            command *temp = new command(pipe_split[i]);
            // cout << "DEBUG "<< pipe_split[i] << " is being parsed" << endl;
            if (i == 0)
            {
                head = temp; // first node
                curr = temp;
            }
            else
            {
                curr->next = temp; // link forward
                temp->prev = curr; // link backward
                curr = temp;       // move curr forward
            }
        }
        if ((head->cmd).size() != 0)
        {
            pipe_commands.push_back(head);
        }
    }
    execute_command(pipe_commands, root_dir);
    return;
}

// trim the spaces and retutn the individual string
string strip(const string &s)
{
    // Remove leading spaces
    auto start = find_if_not(s.begin(), s.end(), ::isspace);
    // Remove trailing spaces
    auto end = find_if_not(s.rbegin(), s.rend(), ::isspace).base();

    return (start < end ? std::string(start, end) : "");
}

// Generator function - finds matches for a given text
char *command_generator(const char *text, int state)
{
    static size_t list_index;
    static size_t len;

    // First call → reset
    if (state == 0)
    {
        list_index = 0;
        len = strlen(text);
    }

    // Loop through commands
    while (list_index < commands.size())
    {
        const string &name = commands[list_index++];
        if (name.compare(0, len, text) == 0)
        {
            return strdup(name.c_str()); // readline will free this
        }
    }

    return nullptr; // no more matches
}

// Completion function
char **command_completion(const char *text, int start, int end)
{
    char **matches = rl_completion_matches(text, command_generator);

    if (matches)
    {
        return matches; // Found a match in the commands
    }

    // No match in commands → let readline do filename completion
    return nullptr;
}

int main(int argc, char *argv[])
{
    shellPID = getpid();
    root_dir = get_cwd();

#ifdef FUZZ_MODE
    // =====================================================
    //                   FUZZING MODE
    // =====================================================
    __AFL_INIT();   // handshake with AFL++

    if (argc < 2) {
        // Ignore usage error in fuzz mode
        return 0;
    }

    while (__AFL_LOOP(1000)) {

        std::ifstream infile(argv[1]);
        if (!infile.is_open()) {
            // Ignore missing file errors during fuzzing
            return 0;
        }

        std::string line;
        while (std::getline(infile, line)) {
            if (line.size() > 1024) line.resize(1024);
            get_input(line);
        }

        // No gcov. No llvm flush here. Pure AFL fuzzing.
    }

    return 0;   // FINISH FUZZ MODE
#else


    // =====================================================
    //              NORMAL INTERACTIVE MODE
    // =====================================================

    if (argc < 2) {
        std::cerr << "Usage: " << argv[0] << " <input_file>" << std::endl;
        return 0;
    }

    std::ifstream infile(argv[1]);
    if (!infile.is_open()) {
        std::cerr << "Failed to open input file." << std::endl;
        return 0;
    }

    std::string line;
    while (std::getline(infile, line)) {
        if (line.size() > 1024) line.resize(1024);
        get_input(line);
    }

    return 0;
#endif


#ifdef NO_EXECUTION
        (void)0;
#else
    // === Normal Interactive Mode ===
    stifle_history(20);
    std::string history_path = root_dir + "/" + "history.txt";
    rl_attempted_completion_function = command_completion;
    
    int fd = open(history_path.c_str(), O_CREAT | O_APPEND, 0644);
    if (fd >= 0) close(fd);
    read_history(history_path.c_str());

    setpgid(shellPID, shellPID);
    signal(SIGTTOU, SIG_IGN);
    tcsetpgrp(STDIN_FILENO, shellPID);

    rl_catch_signals = 0;
    signal(SIGINT, sigint_handler);
    signal(SIGTSTP, sigtstp_handler);
    signal(SIGCHLD, sigchld_handler);
    
    while (true)
    {
        std::string prompt = print_info();
        char *input = readline(prompt.c_str());
        if (input == NULL) break;
        std::string inp(input);

        if (*input)
        {
            if (strip(inp) == "exit")
                break;

            HIST_ENTRY *last = previous_history();
            if (!last || inp != std::string(last->line))
            {
                add_history(input);
                write_history(history_path.c_str());
            }
            free(input);
            get_input(inp);
        }
        else
            free(input);
    }
    return 0;
#endif
}
