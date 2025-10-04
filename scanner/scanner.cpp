#include <iostream>
#include <vector>
#include <string>
#include <sstream>
#include <algorithm>
#include <atomic>
#include <thread>
#include <mutex>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#pragma comment(lib, "ws2_32.lib")

// Variables globales
std::mutex output_mutex;
std::atomic<bool> running(true);
std::atomic<int> ports_scanned(0);
std::atomic<int> ports_found(0);

// Gestionnaire Ctrl+C
BOOL WINAPI ConsoleHandler(DWORD signal) {
    if (signal == CTRL_C_EVENT || signal == CTRL_BREAK_EVENT) {
        {
            std::lock_guard<std::mutex> lock(output_mutex);
            std::cout << "\n\n[!] Interruption detectee (Ctrl+C)" << std::endl;
            std::cout << "[*] Arret en cours..." << std::endl;
            std::cout << "[*] Ports scannes: " << ports_scanned << std::endl;
            std::cout << "[*] Ports ouverts: " << ports_found << std::endl;
        }
        running = false;
        Sleep(1000);
        WSACleanup();
        std::cout << "[+] Programme termine proprement" << std::endl;
        exit(0);
    }
    return TRUE;
}

bool initWinsock() {
    WSADATA wsaData;
    return WSAStartup(MAKEWORD(2, 2), &wsaData) == 0;
}

// Résoudre DNS/FQDN vers IP
std::string resolveHostname(const std::string& hostname) {
    struct addrinfo hints, * result;
    ZeroMemory(&hints, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(hostname.c_str(), NULL, &hints, &result) != 0) {
        return "";
    }

    char ip[INET_ADDRSTRLEN];
    struct sockaddr_in* addr = (struct sockaddr_in*)result->ai_addr;
    inet_ntop(AF_INET, &addr->sin_addr, ip, sizeof(ip));

    freeaddrinfo(result);
    return std::string(ip);
}

// Vérifier si un port est ouvert
bool isPortOpen(const std::string& ip, int port) {
    if (!running) return false;

    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) return false;

    u_long mode = 1;
    ioctlsocket(sock, FIONBIO, &mode);

    sockaddr_in target;
    target.sin_family = AF_INET;
    target.sin_port = htons(port);
    inet_pton(AF_INET, ip.c_str(), &target.sin_addr);

    connect(sock, (sockaddr*)&target, sizeof(target));

    fd_set writefds;
    FD_ZERO(&writefds);
    FD_SET(sock, &writefds);

    timeval tv;
    tv.tv_sec = 1;
    tv.tv_usec = 0;

    bool isOpen = false;
    if (select(0, NULL, &writefds, NULL, &tv) > 0) {
        int error = 0;
        int len = sizeof(error);
        getsockopt(sock, SOL_SOCKET, SO_ERROR, (char*)&error, &len);
        isOpen = (error == 0);
    }

    closesocket(sock);
    ports_scanned++;
    return isOpen;
}

// Parser la chaîne de ports : "80", "80,443,8080", "1-100"
std::vector<int> parsePorts(const std::string& portStr) {
    std::vector<int> ports;

    // Vérifier si c'est un range (contient '-')
    size_t dashPos = portStr.find('-');
    if (dashPos != std::string::npos) {
        // Format: "start-end"
        int start = std::stoi(portStr.substr(0, dashPos));
        int end = std::stoi(portStr.substr(dashPos + 1));

        if (start < 1 || end > 65535 || start > end) {
            std::cerr << "[!] Range de ports invalide: " << portStr << std::endl;
            return ports;
        }

        for (int p = start; p <= end; p++) {
            ports.push_back(p);
        }
        return ports;
    }

    // Sinon, c'est une liste séparée par des virgules
    std::stringstream ss(portStr);
    std::string token;

    while (std::getline(ss, token, ',')) {
        int port = std::stoi(token);
        if (port < 1 || port > 65535) {
            std::cerr << "[!] Port invalide: " << port << std::endl;
            continue;
        }
        ports.push_back(port);
    }

    return ports;
}

// Top 1000 ports
std::vector<int> getTop1000Ports() {
    std::vector<int> ports;

    // Ports courants - pas encore utilisé - TODO : Complété la liste et utilisé cette liste
    int common[] = {
        21, 22, 23, 25, 53, 80, 88, 110, 111, 135, 139, 143, 
        443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080, 8443
    };
    for (int p : common) ports.push_back(p);

    // Ajouter les 1000 premiers ports
    for (int p = 1; p <= 1000; p++) {
        if (std::find(ports.begin(), ports.end(), p) == ports.end()) {
            ports.push_back(p);
        }
    }

    // Garder les 1000 premiers ports
    if (ports.size() > 1000) {
        ports.resize(1000);
    }

    return ports;
}

// Scanner une liste de ports
void scanPorts(const std::string& ip, const std::vector<int>& ports) {
    for (int port : ports) {
        if (!running) break;

        if (isPortOpen(ip, port)) {
            std::lock_guard<std::mutex> lock(output_mutex);
            std::cout << "[+] " << port << "/tcp\tOUVERT" << std::endl;
            ports_found++;
        }

        // Progression tous les 100 ports
        if (ports_scanned % 100 == 0 && ports_scanned > 0) {
            std::lock_guard<std::mutex> lock(output_mutex);
            std::cout << "[*] Progression: " << ports_scanned << "/"
                << ports.size() << " ports" << std::endl;
        }
    }
}

// Scanner avec multithreading
void scanPortsThreaded(const std::string& ip, const std::vector<int>& ports, int numThreads) {
    std::vector<std::thread> threads;
    int portsPerThread = ports.size() / numThreads;

    for (int i = 0; i < numThreads; i++) {
        int start = i * portsPerThread;
        int end = (i == numThreads - 1) ? ports.size() : (i + 1) * portsPerThread;

        std::vector<int> threadPorts(ports.begin() + start, ports.begin() + end);
        threads.emplace_back(scanPorts, ip, threadPorts);
    }

    for (auto& t : threads) {
        if (t.joinable()) t.join();
    }
}

// Afficher l'aide
void printUsage(const char* progName) {
    std::cout << "Scanner de Ports TCP v3.0 - Windows\n" << std::endl;
    std::cout << "Usage:" << std::endl;
    std::cout << "  " << progName << " <target> [-p <ports>]\n" << std::endl;
    std::cout << "Arguments:" << std::endl;
    std::cout << "  <target>       IP, nom DNS ou FQDN (ex: 192.168.1.1, google.com)" << std::endl;
    std::cout << "  -p <ports>     Ports a scanner (optionnel)\n" << std::endl;
    std::cout << "Formats de ports:" << std::endl;
    std::cout << "  Port unique    : -p 80" << std::endl;
    std::cout << "  Liste          : -p 80,443,8080" << std::endl;
    std::cout << "  Range          : -p 1-1000" << std::endl;
    std::cout << "  Par defaut     : Top 1000 ports si -p non specifie\n" << std::endl;
    std::cout << "Exemples:" << std::endl;
    std::cout << "  " << progName << " 192.168.1.1              # Scan top 1000" << std::endl;
    std::cout << "  " << progName << " google.com -p 80         # Scan port 80" << std::endl;
    std::cout << "  " << progName << " 10.0.0.1 -p 80,443,8080  # Scan 3 ports" << std::endl;
    std::cout << "  " << progName << " scanme.evil.org -p 1-100 # Scan range" << std::endl;
}

int main(int argc, char* argv[]) {
    // Vérifier les arguments minimum
    if (argc < 2) {
        printUsage(argv[0]);
        return 1;
    }

    // Vérifier si demande d'aide (-h ou --help)
    std::string firstArg = argv[1];
    if (firstArg == "-h" || firstArg == "--help") {
        printUsage(argv[0]);
        return 0;
    }

    // Activer Ctrl+C handler
    SetConsoleCtrlHandler(ConsoleHandler, TRUE);

    // Initialiser Winsock
    if (!initWinsock()) {
        std::cerr << "[!] Erreur initialisation Winsock" << std::endl;
        return 1;
    }

    // Parser les arguments
    std::string target = argv[1];
    std::vector<int> ports;
    bool useDefaultPorts = true;

    // Chercher l'option -p
    for (int i = 2; i < argc; i++) {
        std::string arg = argv[i];
        if (arg == "-p" && i + 1 < argc) {
            useDefaultPorts = false;
            ports = parsePorts(argv[i + 1]);
            break;
        }
    }

    // Si pas de -p, utiliser les 1000 premiers ports
    if (useDefaultPorts) {
        ports = getTop1000Ports();
    }

    if (ports.empty()) {
        std::cerr << "[!] Aucun port valide a scanner" << std::endl;
        WSACleanup();
        return 1;
    }

    // Résoudre le nom d'hôte si nécessaire
    std::cout << "[*] Resolution de " << target << "..." << std::endl;
    std::string ip = resolveHostname(target);

    if (ip.empty()) {
        // Peut-être déjà une IP
        ip = target;
        // Vérifier si c'est une IP valide
        struct sockaddr_in sa;
        if (inet_pton(AF_INET, ip.c_str(), &(sa.sin_addr)) != 1) {
            std::cerr << "[!] Impossible de resoudre: " << target << std::endl;
            WSACleanup();
            return 1;
        }
    }

    // Afficher les informations du scan
    std::cout << "\n========================================" << std::endl;
    std::cout << "Scanner de Ports TCP v3.0" << std::endl;
    std::cout << "========================================" << std::endl;
    std::cout << "Target        : " << target;
    if (target != ip) {
        std::cout << " (" << ip << ")";
    }
    std::cout << std::endl;
    std::cout << "Ports         : " << ports.size() << " ports" << std::endl;

    if (useDefaultPorts) {
        std::cout << "Mode          : Top 1000 ports" << std::endl;
    }
    else if (ports.size() == 1) {
        std::cout << "Mode          : Port unique" << std::endl;
    }
    else if (ports.size() < 10) {
        std::cout << "Mode          : Liste de ports" << std::endl;
    }
    else {
        std::cout << "Mode          : Range de ports" << std::endl;
    }

    std::cout << "Threads       : " << (ports.size() > 50 ? "10" : "1") << std::endl;
    std::cout << "========================================" << std::endl;
    std::cout << "[*] Appuyez sur Ctrl+C pour arreter\n" << std::endl;

    // Lancer le scan
    auto startTime = GetTickCount64();

    if (ports.size() > 50) {
        // Scan 10 threads pour les gros scans
        scanPortsThreaded(ip, ports, 10);
    }
    else {
        // Scan 5 threads pour les petits scans
        scanPortsThreaded(ip, ports, 5);
    }

    auto endTime = GetTickCount64();
    double duration = (endTime - startTime) / 1000.0;

    // Résultats
    if (running) {
        std::cout << "\n========================================" << std::endl;
        std::cout << "Scan termine" << std::endl;
        std::cout << "========================================" << std::endl;
        std::cout << "Ports scannes : " << ports_scanned << std::endl;
        std::cout << "Ports ouverts : " << ports_found << std::endl;
        std::cout << "Duree         : " << duration << " secondes" << std::endl;
        std::cout << "========================================" << std::endl;
    }

    WSACleanup();
    return 0;
}