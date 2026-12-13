/*
 * 密码学支撑：仓颉标准库暂未提供 PBKDF2，这里通过 C 互操作调用 OpenSSL 实现。
 * 只暴露三个能力：生成安全随机串、计算口令哈希、常量时间比较。
 * 口令与盐以 C 字符串传入，返回的堆内存由仓颉侧负责释放。
 */
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>

static char *encode_hex(const unsigned char *bytes, size_t length) {
    static const char digits[] = "0123456789abcdef";
    char *result = malloc(length * 2 + 1);
    if (result == NULL) return NULL;
    for (size_t i = 0; i < length; ++i) {
        result[i * 2] = digits[bytes[i] >> 4];
        result[i * 2 + 1] = digits[bytes[i] & 15];
    }
    result[length * 2] = '\0';
    return result;
}

/* 生成 length 字节的随机数并转为十六进制串，用于盐、令牌和取票码 */
char *movie_random_hex(int length) {
    unsigned char bytes[32];
    if (length < 1 || length > 32 || RAND_bytes(bytes, length) != 1) return NULL;
    return encode_hex(bytes, (size_t)length);
}

/* PBKDF2-HMAC-SHA256，输出 32 字节摘要的十六进制串 */
char *movie_password_hash(const char *password, const char *salt, int iterations) {
    unsigned char key[32];
    if (iterations < 100000 || iterations > 2000000 || strlen(salt) != 32) return NULL;
    if (PKCS5_PBKDF2_HMAC(password, -1, (const unsigned char *)salt, 32,
                          iterations, EVP_sha256(), sizeof key, key) != 1) return NULL;
    char *result = encode_hex(key, sizeof key);
    OPENSSL_cleanse(key, sizeof key);
    return result;
}

/* 常量时间比较，避免通过响应时间侧信道推断哈希前缀 */
int movie_equal_hash(const char *actual, const char *expected) {
    if (strlen(actual) != 64 || strlen(expected) != 64) return 0;
    return CRYPTO_memcmp(actual, expected, 64) == 0;
}

void movie_free(char *value) { free(value); }
