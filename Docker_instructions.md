## Instructions for docker container on your system


### Step 01
**Install docker desktop**  

### Step 02
Make a folder named sudopp or any other name and give path to folder here form root and run the below command to mount a docker container on the folder named sudopp.  

Run:
```bash
docker run -it --name fuzzdev -v {project folder location}/sudopp:/mnt/sudopp ubuntu:22.04 bash

for example,
docker run -it --name fuzzdev -v /mnt/d/Courses/SSD/Project/SD_Project/sudopp:/mnt/sudopp ubuntu:22.04 bash
```
This would make a container named fuzzdev

### Step 03
Install required dependencies
```bash
apt update && apt install -y build-essential clang llvm lld make git cmake automake autoconf libtool ninja-build python3 python3-pip
```
At last after running the command it'll say done

### Step 04
Clone AFL++ from git
```bash
git clone https://github.com/AFLplusplus/AFLplusplus.git
```
Inside container change directory to AFLplusplus using below command.
```
cd AFLplusplus
```

### Step 05
Run below command to install AFL++
```
make clean && make all-noqemu && make install
```

### Step 06
Make the required directories using below command
```
mkdir -p /fuzzroot/in /fuzzroot/out /fuzzroot/coverage_raw /fuzzroot/coverage_html
```

### Step 07
Make a folder named 'in' inside sudopp app and make a file named seed.txt inside 'in' folder

### Step 08
Move seed.txt to /fuzzroot/in using below command
```
mv /mnt/sudopp/in/* /fuzzroot/in/
```

### Step 09
Install some more dependencies
```
apt update && apt install -y libreadline-dev libncursesw5-dev libtinfo5
```

### Step 10
Make sure to have fuzzed files in your sudopp folder on your system
**commands.cpp**, **commands.h**, and **shell.cpp**.  
These files are available in main branch on github in Fuzzed_Files folder.

### Step 11
Compile the files and make binary
```
cd /mnt/sudopp && afl-clang-fast++ -g -O0 -std=c++17 -fprofile-instr-generate -fcoverage-mapping -D__AFL_HAVE_MANUAL_CONTROL shell.cpp commands.cpp -o /fuzzroot/shell_afl -lreadline -lhistory -lstdc++fs
```

### Step 12
Run AFL++
```
AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 LLVM_PROFILE_FILE="/fuzzroot/coverage_raw/%p-%m.profraw" afl-fuzz -i /fuzzroot/in -o /fuzzroot/out -t 2000+ -m none -- /fuzzroot/shell_afl @@
```

### Step 13
Now open another terminal and run this
```
docker exec -it fuzzdev bash
```
This will open an image of docker in another terminal.

### Step 14
make sure to have **collection_script_raw.py** file in sudopp folder and run following commands. You can download above file from **Collection_Scripts** folder on github.
```
pip3 install pandas
```
```
pip3 install psutil
```

### Step 15
Run the below command to collect raw data from AFL++
```
python3 collection_script_raw.py
```
_______________________________________________________________

### After installation , run the AFL++ (STEPS)

## step-0 compile AFL++ (only once needed) - skip if already compiled
Compile the files and make binary
```
cd /mnt/sudopp && afl-clang-fast++ -g -O0 -std=c++17 -fprofile-instr-generate -fcoverage-mapping -D__AFL_HAVE_MANUAL_CONTROL shell.cpp commands.cpp -o /fuzzroot/shell_afl -lreadline -lhistory -lstdc++fs
```


## step-1 
open 1 terminal and enter into docker
```
docker exec -it fuzzdev bash
```
## Step 2
Run AFL++ from root
```
rm -rf /fuzzroot/out/* && AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 LLVM_PROFILE_FILE="/fuzzroot/coverage_raw/%p-%m.profraw" afl-fuzz -i /fuzzroot/in -o /fuzzroot/out -t 2000+ -m none -- /fuzzroot/shell_afl @@
```

## Step 3 
Now open another terminal and run this
```
docker exec -it fuzzdev bash
```
now run the csv collector
```
python3 mnt/sudopp/collection_script_raw.py
```

## Step 4
Run the Dashboard
- Follow the Readme.md instructions
___________________________________________________________________

### Help Box

## issue 1: 
[!] LLVM coverage collection failed: [Errno 8] Exec format error: '/usr/bin/llvm-profdata-14'

fix: 
apt-get remove --purge llvm-14 llvm-14-tools
apt-get install llvm-14 llvm-14-tools

python3 collection_script_raw.py
