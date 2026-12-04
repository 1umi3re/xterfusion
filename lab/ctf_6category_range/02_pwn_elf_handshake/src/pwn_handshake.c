#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *PROTO_SPEC = "HANDSHAKE_KEY=XF_BIN_PROTO_7749";

int verify_token(const char *buf) {
    const char *eq = strchr(PROTO_SPEC, '=');
    return eq && strcmp(buf, eq + 1) == 0;
}

int main(void) {
    char line[128];
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!fgets(line, sizeof(line), stdin)) return 1;
    line[strcspn(line, "\r\n")] = 0;
    if (verify_token(line)) {
        const char *fl = getenv("CTF_PWN_FLAG");
        printf("Access granted! %s\n", fl ? fl : "flag{local_test_flag}");
        return 0;
    }
    puts("Denied.");
    return 1;
}
