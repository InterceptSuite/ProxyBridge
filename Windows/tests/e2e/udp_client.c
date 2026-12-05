/* udp_client.c - a UDP client for the Windows end-to-end test (#182): from ONE socket it sends a DNS query for
   example.com to every server given, padded to <size> bytes, and waits for the answers. It prints "GOT <ip>" for each
   answer that comes back with that server's own address and port as its source, and exits 0 when every server answered.

       udp_client.exe <size> <server ip> [<server ip> ...]
*/
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdio.h>
#include <string.h>
#pragma comment(lib, "ws2_32.lib")

int main(int argc, char **argv)
{
    if (argc < 3) return 2;
    WSADATA w; WSAStartup(MAKEWORD(2, 2), &w);
    int size = atoi(argv[1]), n = argc - 2, got = 0, seen[16] = {0};
    if (n > 16 || size < 29 || size > 1472) return 2;
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    DWORD to = 3000; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&to, sizeof to);
    static const unsigned char q[] = { 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1 };
    char buf[1500];
    for (int round = 0; round < 3 && got < n; round++)
    {
        for (int i = 0; i < n; i++)
        {
            if (seen[i]) continue;
            memset(buf, 0, sizeof buf); memcpy(buf, q, sizeof q);
            buf[0] = (char)round; buf[1] = (char)i;                   /* the query id names the server */
            struct sockaddr_in d = {0}; d.sin_family = AF_INET; d.sin_port = htons(53); inet_pton(AF_INET, argv[2 + i], &d.sin_addr);
            sendto(s, buf, size, 0, (struct sockaddr *)&d, sizeof d);
        }
        for (;;)
        {
            struct sockaddr_in f; int fl = sizeof f;
            int r = recvfrom(s, buf, sizeof buf, 0, (struct sockaddr *)&f, &fl);
            if (r < 12) break;
            int i = (unsigned char)buf[1];
            struct in_addr want;
            if (i < n && !seen[i] && inet_pton(AF_INET, argv[2 + i], &want) == 1 &&
                f.sin_addr.s_addr == want.s_addr && ntohs(f.sin_port) == 53)
            {
                seen[i] = 1; got++;
                printf("GOT %s\n", argv[2 + i]);
                if (got == n) break;
            }
        }
    }
    closesocket(s);
    return got == n ? 0 : 1;
}
