#include <iostream>
#include <fstream>
#include <string>
#include <vector>

using namespace std;

// This function simulates the core logic of identifying a threat
void analyzeLog(string filename) {
    ifstream logFile(filename);
    string line;
    int failedAttempts = 0;

    if (logFile.is_open()) {
        cout << "--- Starting Log Analysis ---" << endl;
        while (getline(logFile, line)) {
            // Check for the string "FAILED_LOGIN"
            if (line.find("FAILED_LOGIN") != string::npos) {
                failedAttempts++;
                cout << "[ALERT] Suspicious activity detected: " << line << endl;
            }
        }
        logFile.close();
        cout << "--- Analysis Complete ---" << endl;
        cout << "Total failed login attempts found: " << failedAttempts << endl;
    } else {
        cout << "Error: Could not open the file." << endl;
    }
}

int main() {
    // Replace "server_log.txt" with the name of your log file
    string logFile = "server_log.txt"; 
    analyzeLog(logFile);
    return 0;
}