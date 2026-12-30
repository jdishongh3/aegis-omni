#ifndef AEGIS_OMNI_CORE_H
#define AEGIS_OMNI_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    int blocked;
    int unicode_tag_count;
    int bidi_control_count;
    int json_surrogate_hits;
    int directive_hits;
    int base64_suspicious;
    double shannon_entropy;
    char decoded_smuggled[256];
    char reason[256];
    char seal_hex[65];
} omni_airlock_result_t;

typedef struct {
    int allowed;
    int eff_taint;
    uint64_t new_spend;
    int violation_code; /* 0=OK, 1=AIRLOCK, 2=CAP_EXCEEDED, 3=TIER3_NO_HITL, 4=TAINT_ESCALATION, 5=CAP_ATTENUATION, 6=INVALID_TIER */
    char reason[256];
    char proof_hex[65];
} omni_policy_result_t;

typedef struct {
    int allowed;
    int iban_valid;
    int ebcdic_clean;
    int sod_clean;
    char reason[256];
    char frame_hmac_hex[65];
} omni_erp_result_t;

typedef struct {
    int is_elf64;
    int is_pie;
    int has_nx;
    int has_relro;
    int has_full_relro;
    int rwx_segments;
    int score; /* 0..100 */
    int aslr_level;
    int ptrace_scope;
    int kptr_restrict;
    int dmesg_restrict;
    int unpriv_bpf_disabled;
    char summary[256];
} omni_host_audit_t;

/* Cryptographic primitives (zero external dependencies) */
void omni_sha3_256(const uint8_t *in, size_t len, uint8_t out[32]);
void omni_sha256(const uint8_t *in, size_t len, uint8_t out[32]);
void omni_hmac_sha256(const uint8_t *key, size_t klen,
                      const uint8_t *msg, size_t mlen,
                      uint8_t out[32]);
int  omni_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);
void omni_to_hex(const uint8_t *in, size_t len, char *out);

/* RFC 6962 Binary Merkle Tree over 32-byte leaf hashes */
int omni_merkle_root(const uint8_t *leaves_32b, size_t count, uint8_t root_out[32]);
int omni_merkle_verify_chain(const uint8_t *leaves_32b, size_t count, const uint8_t expected_root[32]);

/* Plane II: Multi-Lane Real-Time Airlock & De-obfuscator */
void omni_airlock_scan(const uint8_t *data, size_t len, omni_airlock_result_t *out);

/* Plane III: Kernel-Equivalent Formal PolicyVM (ProofGate-Lean semantics) */
void omni_policy_eval(int session_tainted, int input_tainted, int airlock_blocked,
                      int tier, int hitl_signed, uint64_t cost, uint64_t cum_spend,
                      uint64_t spend_cap, uint32_t delegated_cap_mask,
                      uint32_t required_cap_bit, omni_policy_result_t *out);

/* Plane V: Enterprise SAP S/4HANA & IBM z/OS COBOL Settlement Guard */
void omni_erp_verify(const char *iban, const char *tcodes_csv,
                     const uint8_t *payload, size_t payload_len,
                     uint64_t amount_cents, omni_erp_result_t *out);

/* Plane I: Live Read-Only Linux Host Kernel & ELF64 Hardening Auditor */
void omni_host_audit(const char *elf_path, omni_host_audit_t *out);

/* Library version */
const char *omni_core_version(void);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_OMNI_CORE_H */
