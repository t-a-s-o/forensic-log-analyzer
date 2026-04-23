Features
Automated Log Parsing: Reads raw text-based log files line-by-line.

Threat Detection: Specifically flags FAILED_LOGIN patterns to help security analysts quickly identify unauthorized access attempts.

Modular Design: Built with clean, reusable functions to allow for easy expansion (e.g., adding detection for IP addresses or timestamp filtering).

Technical Requirements
Language: C++

Compiler: g++ or any standard C++17 compatible compiler.

How to Run
Clone this repository:
git clone https://github.com/your-username/forensic-log-analyzer.git

Prepare your server_log.txt file in the project directory.

Compile the program:
g++ main.cpp -o log_analyzer

Execute:
./log_analyzer