/* How long one signature takes, signature by signature. `openssl speed` gives the
 * average; this gives the spread. Signs N different 130-byte messages (the size of
 * a TLS 1.3 CertificateVerify input) and prints percentiles in microseconds.
 *
 *   cc -O2 sign-latency.c -I"$PREFIX/include" -L"$PREFIX/lib" -lcrypto -o sign-latency
 *   ./sign-latency            (PREFIX is the OpenSSL 3.5+ installation)
 */
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define N 50000

static int cmp(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static double now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e6 + t.tv_nsec / 1e3;
}

static void run(const char *label, EVP_PKEY *key, const EVP_MD *md, int pss) {
    static double us[N];
    unsigned char msg[130], sig[8192];
    double sum = 0;
    if (!key) { printf("%-14s key generation failed\n", label); return; }
    for (int i = -2000; i < N; i++) {          /* the first 2,000 are warm-up */
        EVP_MD_CTX *ctx = EVP_MD_CTX_new();
        EVP_PKEY_CTX *pctx = NULL;
        size_t len = sizeof sig;
        RAND_bytes(msg, sizeof msg);
        double t0 = now_us();
        EVP_DigestSignInit(ctx, &pctx, md, NULL, key);
        if (pss) {
            EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING);
            EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST);
        }
        if (EVP_DigestSign(ctx, sig, &len, msg, sizeof msg) != 1) { printf("%-14s sign failed\n", label); exit(1); }
        double t1 = now_us();
        EVP_MD_CTX_free(ctx);
        if (i >= 0) { us[i] = t1 - t0; sum += us[i]; }
    }
    qsort(us, N, sizeof us[0], cmp);
    printf("%-14s %8.1f %8.1f %8.1f %8.1f %8.1f %8.1f %7.1fx\n", label, sum / N,
           us[N / 2], us[N * 90 / 100], us[N * 99 / 100], us[N * 999 / 1000], us[N - 1],
           us[N * 99 / 100] / us[N / 2]);
}

int main(void) {
    printf("%d signatures each, microseconds\n", N);
    printf("%-14s %8s %8s %8s %8s %8s %8s %8s\n", "algorithm", "mean", "p50", "p90", "p99", "p99.9", "max", "p99/p50");
    run("ECDSA P-256", EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256"), EVP_sha256(), 0);
    run("Ed25519", EVP_PKEY_Q_keygen(NULL, NULL, "ED25519"), NULL, 0);
    run("RSA-2048 PSS", EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048), EVP_sha256(), 1);
    run("ML-DSA-44", EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-44"), NULL, 0);
    run("ML-DSA-65", EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65"), NULL, 0);
    return 0;
}
