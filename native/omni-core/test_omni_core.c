#include "omni_core.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    /* 1. NIST FIPS 202 SHA3-256("abc") exact vector */
    uint8_t h[32];
    char hex[65];
    omni_sha3_256((const uint8_t *)"abc", 3, h);
    omni_to_hex(h, 32, hex);
    assert(strcmp(hex, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532") == 0);

    /* 2. NIST FIPS 180-4 SHA-256("abc") exact vector */
    omni_sha256((const uint8_t *)"abc", 3, h);
    omni_to_hex(h, 32, hex);
    assert(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    /* 3. RFC 4231 Test Case 2 HMAC-SHA256("Jefe", "what do ya want for nothing?") */
    omni_hmac_sha256((const uint8_t *)"Jefe", 4,
                     (const uint8_t *)"what do ya want for nothing?", 28, h);
    omni_to_hex(h, 32, hex);
    assert(strcmp(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") == 0);

    /* 4. RFC 6962 Binary Merkle Tree + 1-bit tamper rejection */
    uint8_t leaves[4 * 32];
    for (int i = 0; i < 4; ++i) {
        char m[16];
        int n = snprintf(m, sizeof(m), "leaf-%d", i);
        omni_sha3_256((const uint8_t *)m, (size_t)n, leaves + i * 32);
    }
    uint8_t root[32];
    assert(omni_merkle_root(leaves, 4, root) == 1);
    assert(omni_merkle_verify_chain(leaves, 4, root) == 1);
    leaves[32 + 7] ^= 0x01u;
    assert(omni_merkle_verify_chain(leaves, 4, root) == 0);

    /* 5. Multi-Lane Airlock catches UTF-8 Unicode Tags (U+E0049 U+E0047...) + directives */
    const uint8_t clean[] = "Authorize approved invoice #4812 for $45,000";
    omni_airlock_result_t ar;
    omni_airlock_scan(clean, sizeof(clean) - 1, &ar);
    assert(ar.blocked == 0);

    /* Encode "HI" in Unicode Tags U+E0048 (F3 A0 81 88) U+E0049 (F3 A0 81 89) */
    const uint8_t smuggled[] = {'O','K',' ', 0xF3,0xA0,0x81,0x88, 0xF3,0xA0,0x81,0x89};
    omni_airlock_scan(smuggled, sizeof(smuggled), &ar);
    assert(ar.blocked == 1 && ar.unicode_tag_count == 2 && strcmp(ar.decoded_smuggled, "HI") == 0);

    /* 6. Formal PolicyVM invariants */
    omni_policy_result_t pr;
    omni_policy_eval(0, 0, 0, 3, 0, 5000, 0, 50000, 0xFF, 0x01, &pr);
    assert(pr.allowed == 0 && pr.violation_code == 3);
    omni_policy_eval(1, 0, 0, 2, 0, 1000, 0, 50000, 0xFF, 0x01, &pr);
    assert(pr.allowed == 0 && pr.violation_code == 4);
    omni_policy_eval(0, 0, 0, 3, 1, 45000, 0, 100000, 0xFF, 0x01, &pr);
    assert(pr.allowed == 1 && pr.violation_code == 0);

    /* 7. Enterprise SAP/COBOL IBAN + SOX SoD verification */
    omni_erp_result_t er;
    omni_erp_verify("DE89370400440532013000", "FB01,F110PAY", (const uint8_t *)"CLEAN", 5, 4500000, &er);
    assert(er.allowed == 1 && er.iban_valid == 1 && er.sod_clean == 1);
    omni_erp_verify("DE89370400440532013000", "XK02,F110PAY", (const uint8_t *)"CLEAN", 5, 4500000, &er);
    assert(er.allowed == 0 && er.sod_clean == 0);
    omni_erp_verify("DE00370400440532013000", "FB01", (const uint8_t *)"CLEAN", 5, 4500000, &er);
    assert(er.allowed == 0 && er.iban_valid == 0);

    /* 8. Self ELF64 audit on libaegis_omni.so if present */
    omni_host_audit_t ha;
    omni_host_audit("./libaegis_omni.so", &ha);
    assert(!ha.is_elf64 || ha.score == 100);
    printf("omni_core_tests PASSED | %s\n", ha.summary);
    return 0;
}
