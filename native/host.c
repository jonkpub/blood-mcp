#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int bounded_len(size_t n, size_t max) {
    return n <= max;
}
static int copy_path(const uint8_t *path, size_t n, char *buf, size_t buf_n);

int32_t blood_mcp_sha256(const uint8_t *data, size_t n, uint8_t *out, size_t out_n) {
    if (!out || out_n < 32) return -1;
    if (n > 0 && !data) return -1;
    SHA256(data ? data : (const uint8_t *)"", n, out);
    return 0;
}

int32_t blood_mcp_hmac_sha256(
    const uint8_t *key, size_t key_n,
    const uint8_t *data, size_t n,
    uint8_t *out, size_t out_n
) {
    if (!key || key_n == 0 || !out || out_n < 32) return -1;
    if (n > 0 && !data) return -1;
    unsigned int len = 0;
    if (!HMAC(EVP_sha256(), key, (int)key_n, data ? data : (const uint8_t *)"", n, out, &len)) return -1;
    return len == 32 ? 0 : -1;
}

int32_t blood_mcp_rand_bytes(uint8_t *out, size_t n) {
    if (!out || n == 0 || n > 4096) return -1;
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    size_t got = fread(out, 1, n, f);
    fclose(f);
    return got == n ? 0 : -1;
}

static EVP_PKEY *load_rsa_pem(const uint8_t *pem, size_t pem_n) {
    if (!pem || pem_n == 0 || pem_n > 8192) return NULL;
    BIO *bio = BIO_new_mem_buf(pem, (int)pem_n);
    if (!bio) return NULL;
    EVP_PKEY *key = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!key) return NULL;
    if (EVP_PKEY_base_id(key) != EVP_PKEY_RSA) {
        EVP_PKEY_free(key);
        return NULL;
    }
    if (EVP_PKEY_bits(key) < 2048) {
        EVP_PKEY_free(key);
        return NULL;
    }
    return key;
}

int32_t blood_mcp_distinct_rsa(const uint8_t *left, size_t left_n,
                               const uint8_t *right, size_t right_n) {
    EVP_PKEY *a = load_rsa_pem(left, left_n);
    EVP_PKEY *b = load_rsa_pem(right, right_n);
    int distinct = a && b && EVP_PKEY_eq(a, b) == 0;
    EVP_PKEY_free(a);
    EVP_PKEY_free(b);
    return distinct;
}

int32_t blood_mcp_rsa_bits(const uint8_t *pem, size_t pem_n) {
    EVP_PKEY *key = load_rsa_pem(pem, pem_n);
    if (!key) return -1;
    int bits = EVP_PKEY_bits(key);
    EVP_PKEY_free(key);
    return bits;
}

int32_t blood_mcp_rs256_verify(
    const uint8_t *pem, size_t pem_n,
    const uint8_t *msg, size_t msg_n,
    const uint8_t *sig, size_t sig_n
) {
    if (!msg || msg_n == 0 || !sig || sig_n == 0 || sig_n > 1024) return 0;
    EVP_PKEY *key = load_rsa_pem(pem, pem_n);
    if (!key) return 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = 0;
    if (ctx && EVP_DigestVerifyInit(ctx, NULL, EVP_sha256(), NULL, key) == 1) {
        ok = EVP_DigestVerify(ctx, sig, sig_n, msg, msg_n) == 1;
    }
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok ? 1 : 0;
}

int32_t blood_mcp_rsa_keygen(const uint8_t *priv_path, size_t priv_n, const uint8_t *pub_path, size_t pub_n) {
    char priv_buf[PATH_MAX];
    char pub_buf[PATH_MAX];
    if (copy_path(priv_path, priv_n, priv_buf, sizeof priv_buf) != 0) return -1;
    if (copy_path(pub_path, pub_n, pub_buf, sizeof pub_buf) != 0) return -1;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY *pkey = NULL;
    if (!ctx || EVP_PKEY_keygen_init(ctx) != 1 || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) != 1) {
        EVP_PKEY_CTX_free(ctx);
        return -1;
    }
    if (EVP_PKEY_keygen(ctx, &pkey) != 1) {
        EVP_PKEY_CTX_free(ctx);
        return -1;
    }
    EVP_PKEY_CTX_free(ctx);
    FILE *priv = fopen(priv_buf, "w");
    FILE *pub = fopen(pub_buf, "w");
    int ok = priv && pub && PEM_write_PrivateKey(priv, pkey, NULL, NULL, 0, NULL, NULL) && PEM_write_PUBKEY(pub, pkey);
    if (priv) fclose(priv);
    if (pub) fclose(pub);
    EVP_PKEY_free(pkey);
    if (!ok) return -1;
    chmod(priv_buf, 0600);
    chmod(pub_buf, 0600);
    return 0;
}

int32_t blood_mcp_rs256_sign(
    const uint8_t *pem, size_t pem_n,
    const uint8_t *msg, size_t msg_n,
    uint8_t *out, size_t out_n
) {
    if (!pem || !msg || msg_n == 0 || !out || out_n < 256) return -1;
    BIO *bio = BIO_new_mem_buf(pem, (int)pem_n);
    if (!bio) return -1;
    EVP_PKEY *key = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!key) return -1;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    size_t sig_len = out_n;
    int ok = ctx && EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, key) == 1
        && EVP_DigestSign(ctx, out, &sig_len, msg, msg_n) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    if (!ok || sig_len > 1024) return -1;
    return (int32_t)sig_len;
}

int32_t blood_mcp_ed25519_verify(
    const uint8_t *pubkey, size_t pubkey_n,
    const uint8_t *msg, size_t msg_n,
    const uint8_t *sig, size_t sig_n
) {
    if (!pubkey || pubkey_n != 32 || !msg || msg_n == 0 || !sig || sig_n != 64) return 0;
    EVP_PKEY *key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pubkey, pubkey_n);
    if (!key) return 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = 0;
    if (ctx && EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, key) == 1) {
        ok = EVP_DigestVerify(ctx, sig, sig_n, msg, msg_n) == 1;
    }
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok ? 1 : 0;
}

int32_t blood_mcp_ed25519_keygen(uint8_t *seed_out, size_t seed_n, uint8_t *pub_out, size_t pub_n) {
    if (!seed_out || seed_n != 32 || !pub_out || pub_n != 32) return -1;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    EVP_PKEY *pkey = NULL;
    if (!ctx || EVP_PKEY_keygen_init(ctx) != 1 || EVP_PKEY_keygen(ctx, &pkey) != 1) {
        EVP_PKEY_CTX_free(ctx);
        return -1;
    }
    EVP_PKEY_CTX_free(ctx);
    size_t s_len = 32;
    size_t p_len = 32;
    int ok = EVP_PKEY_get_raw_private_key(pkey, seed_out, &s_len) == 1
        && EVP_PKEY_get_raw_public_key(pkey, pub_out, &p_len) == 1
        && s_len == 32 && p_len == 32;
    EVP_PKEY_free(pkey);
    return ok ? 0 : -1;
}

int32_t blood_mcp_ed25519_sign(
    const uint8_t *seed, size_t seed_n,
    const uint8_t *msg, size_t msg_n,
    uint8_t *out, size_t out_n
) {
    if (!seed || seed_n != 32 || !msg || msg_n == 0 || !out || out_n < 64) return -1;
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, seed_n);
    if (!key) return -1;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    size_t sig_len = out_n;
    int ok = ctx && EVP_DigestSignInit(ctx, NULL, NULL, NULL, key) == 1
        && EVP_DigestSign(ctx, out, &sig_len, msg, msg_n) == 1
        && sig_len == 64;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok ? 64 : -1;
}

int32_t blood_mcp_geteuid(void) {
    return (int32_t)geteuid();
}

int32_t blood_mcp_umask(int32_t mask) {
    return (int32_t)umask((mode_t)mask);
}

static int copy_path(const uint8_t *path, size_t n, char *buf, size_t buf_n) {
    if (!path || n == 0 || n + 1 > buf_n) return -1;
    memcpy(buf, path, n);
    buf[n] = 0;
    return 0;
}

int32_t blood_mcp_private_file(const uint8_t *path, size_t n, uint64_t max_bytes) {
    char buf[4097];
    if (copy_path(path, n, buf, sizeof buf) != 0) return -1;
    struct stat st;
    if (lstat(buf, &st) != 0) return -1;
    if (!S_ISREG(st.st_mode) || st.st_nlink != 1) return -1;
    if (st.st_uid != geteuid()) return -1;
    if (st.st_mode & 077) return -1;
    if ((uint64_t)st.st_size > max_bytes) return -1;
    return 0;
}

int32_t blood_mcp_private_dir(const uint8_t *path, size_t n) {
    char buf[4097];
    if (copy_path(path, n, buf, sizeof buf) != 0) return -1;
    struct stat st;
    if (lstat(buf, &st) != 0) return -1;
    if (!S_ISDIR(st.st_mode) || S_ISLNK(st.st_mode)) return -1;
    if (st.st_uid != geteuid()) return -1;
    if (st.st_mode & 077) return -1;
    return 0;
}

int32_t blood_mcp_chmod(const uint8_t *path, size_t n, int32_t mode) {
    if (!path || n == 0 || n > 4096) return -1;
    char buf[4097];
    memcpy(buf, path, n);
    buf[n] = 0;
    return chmod(buf, (mode_t)mode) == 0 ? 0 : -1;
}

int32_t blood_mcp_mkdir_0700(const uint8_t *path, size_t n) {
    if (!path || n == 0 || n > 4096) return -1;
    char buf[4097];
    memcpy(buf, path, n);
    buf[n] = 0;
    if (mkdir(buf, 0700) == 0) return 0;
    return errno == EEXIST ? 1 : -1;
}

static int walk_bytes(const char *path, uint64_t *total, int depth) {
    if (depth > 32) return -1;
    struct stat st;
    if (lstat(path, &st) != 0) return -1;
    if (S_ISLNK(st.st_mode)) return -1;
    if (S_ISREG(st.st_mode)) {
        *total += (uint64_t)st.st_size;
        return 0;
    }
    if (!S_ISDIR(st.st_mode)) return 0;
    DIR *dir = opendir(path);
    if (!dir) return -1;
    struct dirent *ent;
    int rc = 0;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        char child[4096];
        int wrote = snprintf(child, sizeof child, "%s/%s", path, ent->d_name);
        if (wrote < 0 || (size_t)wrote >= sizeof child) { rc = -1; break; }
        if (walk_bytes(child, total, depth + 1) != 0) { rc = -1; break; }
        if (*total > (1ull << 40)) { rc = -1; break; }
    }
    closedir(dir);
    return rc;
}

int64_t blood_mcp_dir_bytes(const uint8_t *path, size_t n) {
    if (!path || n == 0 || n > 4096) return -1;
    char buf[4097];
    memcpy(buf, path, n);
    buf[n] = 0;
    uint64_t total = 0;
    if (walk_bytes(buf, &total, 0) != 0) return -1;
    if (total > (uint64_t)INT64_MAX) return -1;
    return (int64_t)total;
}

int64_t blood_mcp_sqlite_open(const uint8_t *path, size_t n) {
    if (!path || n == 0 || n > 4096) return 0;
    char buf[4097];
    memcpy(buf, path, n);
    buf[n] = 0;
    sqlite3 *db = NULL;
    int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
    if (sqlite3_open_v2(buf, &db, flags, NULL) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return 0;
    }
    sqlite3_busy_timeout(db, 2000);
    sqlite3_exec(db, "PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;", NULL, NULL, NULL);
    return (int64_t)(uintptr_t)db;
}

int32_t blood_mcp_sqlite_close(int64_t handle) {
    if (handle == 0) return -1;
    sqlite3 *db = (sqlite3 *)(uintptr_t)handle;
    return sqlite3_close(db) == SQLITE_OK ? 0 : -1;
}

static int bind_json_params(sqlite3_stmt *stmt, const char *json, size_t json_n) {
    if (!json || json_n == 0) return sqlite3_bind_parameter_count(stmt) == 0 ? 0 : -1;
    /* Minimal JSON array parser for strings, ints, and nulls. */
    size_t i = 0;
    while (i < json_n && (json[i] == ' ' || json[i] == '\n' || json[i] == '\t')) i++;
    if (i >= json_n || json[i] != '[') return -1;
    i++;
    int idx = 1;
    int expect_value = 1;
    while (i < json_n) {
        while (i < json_n && (json[i] == ' ' || json[i] == '\n' || json[i] == '\t' || json[i] == ',')) {
            if (json[i] == ',') expect_value = 1;
            i++;
        }
        if (i < json_n && json[i] == ']') {
            return expect_value && idx == 1 ? (sqlite3_bind_parameter_count(stmt) == 0 ? 0 : -1)
                                            : (idx - 1 == sqlite3_bind_parameter_count(stmt) ? 0 : -1);
        }
        if (!expect_value) return -1;
        if (i + 4 <= json_n && strncmp(json + i, "null", 4) == 0) {
            if (sqlite3_bind_null(stmt, idx++) != SQLITE_OK) return -1;
            i += 4;
            expect_value = 0;
            continue;
        }
        if (json[i] == '"') {
            i++;
            size_t cap = json_n + 1;
            char *tmp = (char *)malloc(cap);
            if (!tmp) return -1;
            size_t t = 0;
            while (i < json_n && json[i] != '"') {
                if (json[i] == '\\') {
                    i++;
                    if (i >= json_n) { free(tmp); return -1; }
                    char c = json[i];
                    if (c == '"' || c == '\\' || c == '/') tmp[t++] = c;
                    else if (c == 'n') tmp[t++] = '\n';
                    else if (c == 't') tmp[t++] = '\t';
                    else if (c == 'r') tmp[t++] = '\r';
                    else { free(tmp); return -1; }
                } else {
                    tmp[t++] = json[i];
                }
                if (t >= cap) { free(tmp); return -1; }
                i++;
            }
            if (i >= json_n || json[i] != '"') { free(tmp); return -1; }
            i++;
            int bind_rc = sqlite3_bind_text(stmt, idx++, tmp, (int)t, SQLITE_TRANSIENT);
            free(tmp);
            if (bind_rc != SQLITE_OK) return -1;
            expect_value = 0;
            continue;
        }
        if (json[i] == '-' || (json[i] >= '0' && json[i] <= '9')) {
            char *end = NULL;
            long long v = strtoll(json + i, &end, 10);
            if (!end || end == json + i) return -1;
            if (sqlite3_bind_int64(stmt, idx++, (sqlite3_int64)v) != SQLITE_OK) return -1;
            i = (size_t)(end - json);
            expect_value = 0;
            continue;
        }
        return -1;
    }
    return -1;
}

int32_t blood_mcp_sqlite_exec(
    int64_t handle,
    const uint8_t *sql, size_t sql_n,
    const uint8_t *params, size_t params_n
) {
    if (handle == 0 || !sql || sql_n == 0 || sql_n > 65536) return -1;
    if (!bounded_len(params_n, 262144)) return -1;
    sqlite3 *db = (sqlite3 *)(uintptr_t)handle;
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, (const char *)sql, (int)sql_n, &stmt, NULL) != SQLITE_OK) return -1;
    if (bind_json_params(stmt, params ? (const char *)params : "[]", params ? params_n : 2) != 0) {
        sqlite3_finalize(stmt);
        return -1;
    }
    int step = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (step == SQLITE_DONE || step == SQLITE_ROW) ? 0 : -1;
}

static int json_escape(const char *s, char *out, size_t out_n, size_t *used) {
    size_t u = *used;
    if (u + 1 >= out_n) return -1;
    out[u++] = '"';
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        const char *esc = NULL;
        char tmp[7];
        if (c == '"') esc = "\\\"";
        else if (c == '\\') esc = "\\\\";
        else if (c == '\n') esc = "\\n";
        else if (c == '\r') esc = "\\r";
        else if (c == '\t') esc = "\\t";
        else if (c < 32) {
            snprintf(tmp, sizeof tmp, "\\u%04x", c);
            esc = tmp;
        }
        if (esc) {
            size_t el = strlen(esc);
            if (u + el >= out_n) return -1;
            memcpy(out + u, esc, el);
            u += el;
        } else {
            if (u + 1 >= out_n) return -1;
            out[u++] = (char)c;
        }
    }
    if (u + 1 >= out_n) return -1;
    out[u++] = '"';
    *used = u;
    return 0;
}

int64_t blood_mcp_sqlite_query(
    int64_t handle,
    const uint8_t *sql, size_t sql_n,
    const uint8_t *params, size_t params_n,
    uint8_t *out, size_t out_n
) {
    if (handle == 0 || !sql || sql_n == 0 || sql_n > 65536 || !out || out_n < 3) return -1;
    if (!bounded_len(params_n, 262144)) return -1;
    sqlite3 *db = (sqlite3 *)(uintptr_t)handle;
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, (const char *)sql, (int)sql_n, &stmt, NULL) != SQLITE_OK) return -1;
    if (bind_json_params(stmt, params ? (const char *)params : "[]", params ? params_n : 2) != 0) {
        sqlite3_finalize(stmt);
        return -1;
    }
    size_t used = 0;
    out[used++] = '[';
    int first_row = 1;
    int cols = sqlite3_column_count(stmt);
    while (1) {
        int step = sqlite3_step(stmt);
        if (step == SQLITE_DONE) break;
        if (step != SQLITE_ROW) {
            sqlite3_finalize(stmt);
            return -1;
        }
        if (!first_row) {
            if (used + 1 >= out_n) { sqlite3_finalize(stmt); return -1; }
            out[used++] = ',';
        }
        first_row = 0;
        if (used + 1 >= out_n) { sqlite3_finalize(stmt); return -1; }
        out[used++] = '{';
        for (int c = 0; c < cols; c++) {
            if (c) {
                if (used + 1 >= out_n) { sqlite3_finalize(stmt); return -1; }
                out[used++] = ',';
            }
            const char *name = sqlite3_column_name(stmt, c);
            if (json_escape(name ? name : "", (char *)out, out_n, &used) != 0) {
                sqlite3_finalize(stmt);
                return -1;
            }
            if (used + 1 >= out_n) { sqlite3_finalize(stmt); return -1; }
            out[used++] = ':';
            int type = sqlite3_column_type(stmt, c);
            if (type == SQLITE_NULL) {
                if (used + 4 >= out_n) { sqlite3_finalize(stmt); return -1; }
                memcpy(out + used, "null", 4);
                used += 4;
            } else if (type == SQLITE_INTEGER) {
                char num[32];
                int n = snprintf(num, sizeof num, "%lld", (long long)sqlite3_column_int64(stmt, c));
                if (n < 0 || used + (size_t)n >= out_n) { sqlite3_finalize(stmt); return -1; }
                memcpy(out + used, num, (size_t)n);
                used += (size_t)n;
            } else {
                const unsigned char *text = sqlite3_column_text(stmt, c);
                if (json_escape(text ? (const char *)text : "", (char *)out, out_n, &used) != 0) {
                    sqlite3_finalize(stmt);
                    return -1;
                }
            }
        }
        if (used + 1 >= out_n) { sqlite3_finalize(stmt); return -1; }
        out[used++] = '}';
    }
    sqlite3_finalize(stmt);
    if (used + 1 >= out_n) return -1;
    out[used++] = ']';
    return (int64_t)used;
}
