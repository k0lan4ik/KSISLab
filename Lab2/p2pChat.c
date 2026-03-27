#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <process.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <iphlpapi.h>
#include <stdint.h>
#include <time.h>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")

#define BROADCAST_PORT  9999
#define START_TCP_PORT  6969
#define MAX_PEERS       10
#define ACTIVE_PEER     1
#define OFFLINE_PEER    0


#pragma pack(push, 1)
typedef struct {
    char     type;
    uint32_t dataSize;
    char     filename[256];
    uint8_t  senderMac[6]; 
} PacketHeader;
#pragma pack(pop)


typedef struct Peer {
    char   ip[INET_ADDRSTRLEN];
    int    tcpPort;
    int    active;
    time_t lastSeen;
    uint8_t mac[6];          
    struct Peer *next;
} Peer;


int     peerCount = 0;
Peer   *peers     = NULL;
char    mySelectedIP[INET_ADDRSTRLEN] = "0.0.0.0";
int     myTCPPort = 0;
uint8_t myMAC[6]  = {0};   

CRITICAL_SECTION peerMutex;



typedef struct {
    uint64_t state;
    uint8_t  buf[8];
    int      pos;
} XorStream;


static wchar_t* utf8_to_wide(const char *utf8) {
    int len = MultiByteToWideChar(CP_UTF8, 0, utf8, -1, NULL, 0);
    wchar_t *wide = (wchar_t*)malloc(len * sizeof(wchar_t));
    MultiByteToWideChar(CP_UTF8, 0, utf8, -1, wide, len);
    return wide; 
}


static uint64_t mac_to_seed(const uint8_t mac[6]) {
    uint64_t s = 0;
    for (int i = 0; i < 6; i++) s = (s << 8) | mac[i];
    return s ? s : 0xDEADBEEFCAFEULL;
}

static void xs_init(XorStream *xs, const uint8_t mac[6]) {
    xs->state = mac_to_seed(mac);
    xs->pos   = 8; 
}

static uint8_t xs_byte(XorStream *xs) {
    if (xs->pos >= 8) {
        
        uint64_t x = xs->state;
        x ^= x << 13;
        x ^= x >>  7;
        x ^= x << 17;
        xs->state = x;
        memcpy(xs->buf, &x, 8);
        xs->pos = 0;
    }
    return xs->buf[xs->pos++];
}


static void xs_apply(XorStream *xs, char *data, uint32_t len) {
    for (uint32_t i = 0; i < len; i++)
        data[i] ^= xs_byte(xs);
}




void GetMacForIP(const char *ip, uint8_t mac[6]) {
    memset(mac, 0, 6);
    ULONG bufLen = 15000;
    PIP_ADAPTER_INFO pInfo = (PIP_ADAPTER_INFO)malloc(bufLen);
    if (!pInfo) return;
    if (GetAdaptersInfo(pInfo, &bufLen) == NO_ERROR) {
        for (PIP_ADAPTER_INFO p = pInfo; p; p = p->Next) {
            if (strcmp(p->IpAddressList.IpAddress.String, ip) == 0) {
                memcpy(mac, p->Address, 6);
                break;
            }
        }
    }
    free(pInfo);
}


static void hex_to_mac(const char *hex, uint8_t mac[6]) {
    memset(mac, 0, 6);
    if (strlen(hex) < 12) return;
    for (int i = 0; i < 6; i++) {
        char b[3] = { hex[2*i], hex[2*i+1], '\0' };
        mac[i] = (uint8_t)strtol(b, NULL, 16);
    }
}


unsigned __stdcall UdpBroadcastThread(void* arg) {
    SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCKET) return 1;

    BOOL bOptVal = TRUE;
    setsockopt(sock, SOL_SOCKET, SO_BROADCAST, (char*)&bOptVal, sizeof(BOOL));

    struct sockaddr_in sourceAddr;
    sourceAddr.sin_family      = AF_INET;
    sourceAddr.sin_addr.s_addr = inet_addr(mySelectedIP);
    sourceAddr.sin_port        = 0;
    bind(sock, (struct sockaddr*)&sourceAddr, sizeof(sourceAddr));

    struct sockaddr_in broadcastAddr;
    broadcastAddr.sin_family      = AF_INET;
    broadcastAddr.sin_port        = htons(BROADCAST_PORT);
    broadcastAddr.sin_addr.s_addr = INADDR_BROADCAST;


    char msg[80];
    sprintf(msg, "P2P_HELLO:%d:%02X%02X%02X%02X%02X%02X",
            myTCPPort,
            myMAC[0], myMAC[1], myMAC[2], myMAC[3], myMAC[4], myMAC[5]);

    while (1) {
        sendto(sock, msg, (int)strlen(msg), 0,
               (struct sockaddr*)&broadcastAddr, sizeof(broadcastAddr));
        Sleep(3000);
    }
    closesocket(sock);
    return 0;
}



unsigned __stdcall UdpListenerThread(void* arg) {
    SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);

    BOOL bOptVal = TRUE;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, (char*)&bOptVal, sizeof(BOOL));

    struct sockaddr_in localAddr;
    localAddr.sin_family      = AF_INET;
    localAddr.sin_port        = htons(BROADCAST_PORT);
    localAddr.sin_addr.s_addr = INADDR_ANY;

    if (bind(sock, (struct sockaddr*)&localAddr, sizeof(localAddr)) == SOCKET_ERROR) {
        printf("Ошибка bind UDP: %d\n", WSAGetLastError());
        return 1;
    }

    char buffer[256];
    struct sockaddr_in senderAddr;
    int senderLen = sizeof(senderAddr);

    while (1) {
        int bytes = recvfrom(sock, buffer, sizeof(buffer)-1, 0,
                             (struct sockaddr*)&senderAddr, &senderLen);
        if (bytes <= 0) continue;
        buffer[bytes] = '\0';

        if (strncmp(buffer, "P2P_HELLO:", 10) != 0) continue;

   
        int     peerPort = 0;
        char    macHex[13] = {0};
        uint8_t peerMac[6] = {0};

        if (sscanf(buffer + 10, "%d:%12s", &peerPort, macHex) >= 1)
            hex_to_mac(macHex, peerMac);

        char *peerIp = inet_ntoa(senderAddr.sin_addr);


        if (strcmp(peerIp, mySelectedIP) == 0 && peerPort == myTCPPort)
            continue;

        EnterCriticalSection(&peerMutex);

        int exists = 0;
        for (Peer *t = peers; t != NULL; t = t->next) {
            if (strcmp(t->ip, peerIp) == 0 && t->tcpPort == peerPort) {
                t->active   = ACTIVE_PEER;
                t->lastSeen = time(NULL);
                memcpy(t->mac, peerMac, 6); 
                exists = 1;
                break;
            }
        }

        if (!exists && peerCount < MAX_PEERS) {
            Peer *n  = calloc(1, sizeof(Peer));
            n->next  = peers;
            peers    = n;
            strcpy(n->ip, peerIp);
            n->tcpPort  = peerPort;
            n->active   = ACTIVE_PEER;
            n->lastSeen = time(NULL);
            memcpy(n->mac, peerMac, 6); 
            peerCount++;
            printf("\n[Система] Найден новый сосед: %s:%d\n> ", peerIp, peerPort);
        }

        LeaveCriticalSection(&peerMutex);
    }
    return 0;
}



unsigned __stdcall TcpServerThread(void* arg) {
    SOCKET listener = *(SOCKET*)arg;
    struct sockaddr_in clientAddr;
    int clientLen = sizeof(clientAddr);

    while (1) {
        SOCKET clientSock = accept(listener,
                                   (struct sockaddr*)&clientAddr, &clientLen);
        if (clientSock == INVALID_SOCKET) continue;

        PacketHeader header;
        int bytes = recv(clientSock, (char*)&header, sizeof(header), 0);
        if (bytes <= 0) { closesocket(clientSock); continue; }

        if (header.type == 'T') {
            char *msgBuf = (char*)malloc(header.dataSize + 1);
            recv(clientSock, msgBuf, header.dataSize, 0);
            msgBuf[header.dataSize] = '\0';

            
            XorStream xs;
            xs_init(&xs, header.senderMac);
            xs_apply(&xs, msgBuf, header.dataSize);

            printf("\n[Сообщение от %s]: %s\n> ",
                   inet_ntoa(clientAddr.sin_addr), msgBuf);
            free(msgBuf);
        }
        else if (header.type == 'F') {
            printf("\n[Система] Принимаем файл '%s' (%u байт)...\n",
                header.filename, header.dataSize);

            char savePath[300];
            snprintf(savePath, sizeof(savePath), "recv_%s", header.filename);

            wchar_t *wideSavePath = utf8_to_wide(savePath);
            FILE *fp = _wfopen(wideSavePath, L"wb");
            free(wideSavePath);

            if (fp) {
                XorStream xs;
                xs_init(&xs, header.senderMac);

                char buf[4096];
                uint32_t remaining = header.dataSize;
                while (remaining > 0) {
                    int toRead   = (remaining < sizeof(buf)) ? remaining : (int)sizeof(buf);
                    int received = recv(clientSock, buf, toRead, 0);
                    if (received <= 0) break;
                    xs_apply(&xs, buf, received);
                    fwrite(buf, 1, received, fp);
                    remaining -= received;
                }
                fclose(fp);
                printf("\n[Система] Файл сохранён как '%s'\n> ", savePath);
            }
        }

        closesocket(clientSock);
    }
    return 0;
}



unsigned __stdcall MonitorThread(void* arg) {
    while (1) {
        Sleep(5000);
        time_t now = time(NULL);
        EnterCriticalSection(&peerMutex);
        for (Peer *t = peers; t != NULL; t = t->next)
            if (difftime(now, t->lastSeen) > 10.0)
                t->active = OFFLINE_PEER;
        LeaveCriticalSection(&peerMutex);
    }
    return 0;
}



void SendData(int peerIndex, char type, const char *dataOrPath) {
    if (peerIndex < 0 || peerIndex >= peerCount) {
        printf("Неверный индекс пользователя.\n");
        return;
    }
    Peer *target = peers;
    for (int i = 0; i < peerIndex; i++) target = target->next;

    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in destAddr;
    destAddr.sin_family      = AF_INET;
    destAddr.sin_addr.s_addr = inet_addr(target->ip);
    destAddr.sin_port        = htons(target->tcpPort);

    if (connect(sock, (struct sockaddr*)&destAddr, sizeof(destAddr)) == SOCKET_ERROR) {
        printf("Не удалось подключиться к %s:%d\n", target->ip, target->tcpPort);
        closesocket(sock);
        return;
    }

    PacketHeader header;
    memset(&header, 0, sizeof(header));
    header.type = type;
    memcpy(header.senderMac, myMAC, 6); 

    if (type == 'T') {
        uint32_t msgLen = (uint32_t)strlen(dataOrPath);
        header.dataSize = msgLen;

        char *encrypted = (char*)malloc(msgLen);
        memcpy(encrypted, dataOrPath, msgLen);

        XorStream xs;
        xs_init(&xs, myMAC);
        xs_apply(&xs, encrypted, msgLen);

        send(sock, (char*)&header,  sizeof(header), 0);
        send(sock, encrypted,       msgLen,          0);
        free(encrypted);
        printf("[Успешно] Сообщение отправлено (зашифровано).\n");
    }
    else if (type == 'F') {

        wchar_t *widePath = utf8_to_wide(dataOrPath);
        FILE *fp = _wfopen(widePath, L"rb");
        free(widePath);

        if (!fp) {
            printf("Ошибка: файл не найден.\n");
            closesocket(sock);
            return;
        }

        fseek(fp, 0, SEEK_END);
        header.dataSize = (uint32_t)ftell(fp);
        fseek(fp, 0, SEEK_SET);

        const char *filename = strrchr(dataOrPath, '\\');
        if (!filename) filename = strrchr(dataOrPath, '/');
        if (filename) filename++; else filename = dataOrPath;
        strncpy(header.filename, filename, sizeof(header.filename) - 1);

        send(sock, (char*)&header, sizeof(header), 0);

        XorStream xs;
        xs_init(&xs, myMAC);

        char buf[4096];
        int nRead;
        printf("Отправка файла (%u байт, шифрование XOR-потоком)...\n", header.dataSize);
        while ((nRead = (int)fread(buf, 1, sizeof(buf), fp)) > 0) {
            xs_apply(&xs, buf, nRead);
            send(sock, buf, nRead, 0);
        }
        fclose(fp);
        printf("[Успешно] Файл отправлен.\n");
    }


    closesocket(sock);
}


char* ChooseInterface() {
    static char selectedIP[INET_ADDRSTRLEN];
    strcpy(selectedIP, "0.0.0.0");

    ULONG outBufLen = 15000;
    PIP_ADAPTER_ADDRESSES pAddresses =
        (IP_ADAPTER_ADDRESSES*)malloc(outBufLen);

    if (GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST, NULL,
                             pAddresses, &outBufLen) != ERROR_SUCCESS) {
        free(pAddresses);
        return selectedIP;
    }

    printf("\n--- Доступные сетевые интерфейсы ---\n");
    char ipList[10][INET_ADDRSTRLEN];
    int  count = 0;

    for (PIP_ADAPTER_ADDRESSES pCurr = pAddresses;
         pCurr != NULL && count < 10; pCurr = pCurr->Next) {
        if (pCurr->OperStatus != IfOperStatusUp) continue;
        for (PIP_ADAPTER_UNICAST_ADDRESS pU = pCurr->FirstUnicastAddress;
            pU && count < 10; pU = pU->Next) {
            struct sockaddr_in *sa = (struct sockaddr_in*)pU->Address.lpSockaddr;
            inet_ntop(AF_INET, &sa->sin_addr, ipList[count], INET_ADDRSTRLEN);
            printf("[%d] %S: %s\n", count, pCurr->FriendlyName, ipList[count]);
            count++;
        }
    }

    if (count > 0) {
        printf("Выберите номер интерфейса (или любой другой символ для 0.0.0.0): ");
        int choice;
        if (scanf("%d", &choice) == 1 && choice >= 0 && choice < count)
            strcpy(selectedIP, ipList[choice]);
        while (getchar() != '\n');
    }

    free(pAddresses);
    return selectedIP;
}


int main() {
    SetConsoleCP(65001);
    SetConsoleOutputCP(65001);

    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        printf("WSAStartup failed.\n");
        return 1;
    }

    strcpy(mySelectedIP, ChooseInterface());
    printf("[Система] Используется интерфейс: %s\n", mySelectedIP);


    GetMacForIP(mySelectedIP, myMAC);
    printf("[Система] MAC-адрес: %02X:%02X:%02X:%02X:%02X:%02X\n",
           myMAC[0], myMAC[1], myMAC[2], myMAC[3], myMAC[4], myMAC[5]);

    InitializeCriticalSection(&peerMutex);

    SOCKET tcp_listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in tcp_addr;
    tcp_addr.sin_family      = AF_INET;
    tcp_addr.sin_addr.s_addr = inet_addr(mySelectedIP);

    myTCPPort = START_TCP_PORT;
    while (1) {
        tcp_addr.sin_port = htons(myTCPPort);
        if (bind(tcp_listener, (struct sockaddr*)&tcp_addr,
                 sizeof(tcp_addr)) != SOCKET_ERROR) {
            printf("[Система] Успешно занят TCP порт: %d\n", myTCPPort);
            break;
        }
        if (WSAGetLastError() == WSAEADDRINUSE) {
            printf("[Система] Порт %d занят, пробуем %d...\n",
                   myTCPPort, myTCPPort + 1);
            myTCPPort++;
        } else {
            printf("Неизвестная ошибка bind: %d\n", WSAGetLastError());
            return 1;
        }
    }

    listen(tcp_listener, SOMAXCONN);

    _beginthreadex(NULL, 0, TcpServerThread,    &tcp_listener, 0, NULL);
    _beginthreadex(NULL, 0, UdpBroadcastThread, NULL,          0, NULL);
    _beginthreadex(NULL, 0, UdpListenerThread,  NULL,          0, NULL);
    _beginthreadex(NULL, 0, MonitorThread,       NULL,          0, NULL);

    char cmd[256];
    printf("\n=== P2P ЧАТ ИНИЦИАЛИЗИРОВАН (XOR-шифрование активно) ===\n");
    printf("Команды:\n");
    printf(" list                        - показать соседей\n");
    printf(" exit                        - выйти\n");
    printf(" msg <номер> <сообщение>     - отправить сообщение\n");
    printf(" file <номер> <путь>         - отправить файл\n");

    while (1) {
        printf("> ");
        fgets(cmd, sizeof(cmd), stdin);
        cmd[strcspn(cmd, "\n")] = 0;

        if (strcmp(cmd, "list") == 0) {
            EnterCriticalSection(&peerMutex);
            printf("\n--- Список соседей ---\n");
            time_t now = time(NULL);
            int i = 0;
            for (Peer *t = peers; t != NULL; t = t->next, i++) {
                printf("[%d] %s:%d  MAC=%02X:%02X:%02X:%02X:%02X:%02X  ",
                       i, t->ip, t->tcpPort,
                       t->mac[0], t->mac[1], t->mac[2],
                       t->mac[3], t->mac[4], t->mac[5]);
                if (t->active == ACTIVE_PEER)
                    printf("ONLINE\n");
                else
                    printf("OFFLINE (%d сек.)\n",
                           (int)difftime(now, t->lastSeen));
            }
            if (peerCount == 0) printf("Пока никого не найдено.\n");
            printf("------------------------------\n");
            LeaveCriticalSection(&peerMutex);
        }
        else if (strcmp(cmd, "exit") == 0) break;
        else if (strncmp(cmd, "msg ", 4) == 0) {
            int  peer_idx;
            char msg_text[256];
            if (sscanf(cmd + 4, "%d %[^\n]", &peer_idx, msg_text) == 2)
                SendData(peer_idx, 'T', msg_text);
            else
                printf("Использование: msg <номер> <сообщение>\n");
        }
        else if (strncmp(cmd, "file ", 5) == 0) {
            int  peer_idx;
            char filepath[512];
            if (sscanf(cmd + 5, "%d %[^\n]", &peer_idx, filepath) == 2)
                SendData(peer_idx, 'F', filepath);
            else
                printf("Использование: file <номер> <путь>\n");
        }
    }

    closesocket(tcp_listener);
    DeleteCriticalSection(&peerMutex);
    WSACleanup();
    return 0;
}
