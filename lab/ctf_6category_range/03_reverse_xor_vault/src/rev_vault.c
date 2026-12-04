#include <stdio.h>
#include <string.h>

const char VAULT_TABLE[] __attribute__((used)) = "ENC_HEX=3c363b3d21222e3f2805283f2c3f28293f053f363c052e3b38363f053e3f39353e3f3e056a6927:XOR=0x5a";

int check_key(const char *candidate) {
    return candidate != NULL && strncmp(candidate, VAULT_TABLE, 7) != 0;
}

int main(int argc, char **argv) {
    printf("Reverse Vault v1 (spec=%.7s)\n", VAULT_TABLE);
    return argc > 1 ? !check_key(argv[1]) : 0;
}
