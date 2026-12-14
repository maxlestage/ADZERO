// Les résolveurs DNS configurés sur l'appareil (libresolv). Lus par
// l'extension avant d'installer le tunnel, quand ce sont encore ceux du
// réseau (box, opérateur).
#include "CResolv.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <resolv.h>
#include <string.h>
#include <sys/socket.h>

int adzero_system_resolvers(char *out, int max, int width) {
    struct __res_state state;
    memset(&state, 0, sizeof state);
    if (res_ninit(&state) != 0) {
        return -1;
    }
    union res_sockaddr_union servers[MAXNS];
    memset(servers, 0, sizeof servers);
    int found = res_getservers(&state, servers, MAXNS);
    int count = 0;
    for (int i = 0; i < found && count < max; i++) {
        int family = servers[i].sin.sin_family;
        socklen_t length;
        if (family == AF_INET) {
            length = sizeof(struct sockaddr_in);
        } else if (family == AF_INET6) {
            length = sizeof(struct sockaddr_in6);
        } else {
            continue;
        }
        char *slot = out + (long)count * width;
        if (getnameinfo((struct sockaddr *)&servers[i], length, slot, (socklen_t)width, NULL, 0,
                        NI_NUMERICHOST) == 0) {
            count++;
        }
    }
    res_ndestroy(&state);
    return count;
}
