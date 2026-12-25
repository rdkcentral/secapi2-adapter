/**
 * Copyright 2020-2022 Comcast Cable Communications Management, LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "key.h" // NOLINT
#include "cipher.h"
#include "sec_security_store.h"
#include "sec_security_utils.h"
#include "test_ctx.h"
#include <cerrno>
#include <cstdlib>
#include <dirent.h>
#include <memory>
#include <pthread.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#if OPENSSL_VERSION_NUMBER < 0x10100000L
#include <openssl/pem.h>
#endif

static int Sec_DisablePassphrasePrompt(char* buf, int size, int rwflag, void* u) {
    return 0;
}

static Sec_Result BigNumToBuffer(const BIGNUM* bignum, SEC_BYTE* buffer, SEC_SIZE buffer_len) {
    SEC_SIZE num_bytes;

    memset(buffer, 0, buffer_len);
    num_bytes = BN_num_bytes(bignum);

    if (num_bytes > buffer_len) {
        SEC_LOG_ERROR("Buffer not large enough.  needed: %d, actual: %d", num_bytes, buffer_len);
        return SEC_RESULT_FAILURE;
    }

    BN_bn2bin(bignum, buffer + buffer_len - num_bytes);

    return SEC_RESULT_SUCCESS;
}

static void RSAToPubBinary(RSA* rsa, Sec_RSARawPublicKey* binary) {
    Sec_Uint32ToBEBytes(RSA_size(rsa), binary->modulus_len_be);

#if OPENSSL_VERSION_NUMBER < 0x10100000L
    BigNumToBuffer(rsa->n, binary->n, Sec_BEBytesToUint32(binary->modulus_len_be));
    BigNumToBuffer(rsa->e, binary->e, 4);
#else
    const BIGNUM* n = nullptr;
    const BIGNUM* e = nullptr;
    RSA_get0_key(rsa, &n, &e, nullptr);
    BigNumToBuffer(const_cast<BIGNUM*>(n), binary->n, Sec_BEBytesToUint32(binary->modulus_len_be));
    BigNumToBuffer(const_cast<BIGNUM*>(e), binary->e, 4);
#endif
}

static Sec_Result aesKeyCheck(Sec_ProcessorHandle* processorHandle, SEC_OBJECTID id_first, SEC_OBJECTID id_second) {
    SEC_PRINT("--- aes key check ---\n");

    std::vector<SEC_BYTE> clear = TestCtx::random(SEC_AES_BLOCK_SIZE);
    TestCtx::printHex("clear", clear);

    std::vector<SEC_BYTE> cipher_first;
    cipher_first.resize(SEC_AES_BLOCK_SIZE);
    SEC_SIZE cipher_first_len;

    if (SecCipher_SingleInputId(processorHandle, SEC_CIPHERALGORITHM_AES_ECB_NO_PADDING, SEC_CIPHERMODE_ENCRYPT,
                id_first, nullptr, clear.data(), clear.size(), cipher_first.data(), cipher_first.size(),
                &cipher_first_len) != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecCipher_SingleInputId failed");
        return SEC_RESULT_FAILURE;
    }

    cipher_first.resize(cipher_first_len);
    TestCtx::printHex("cipher_first", cipher_first);

    std::vector<SEC_BYTE> cipher_second;
    cipher_second.resize(SEC_AES_BLOCK_SIZE);
    SEC_SIZE cipher_second_len;

    if (SecCipher_SingleInputId(processorHandle, SEC_CIPHERALGORITHM_AES_ECB_NO_PADDING, SEC_CIPHERMODE_ENCRYPT,
                id_second, nullptr, clear.data(), clear.size(), cipher_second.data(), cipher_second.size(),
                &cipher_second_len) != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecCipher_SingleInputId failed");
        return SEC_RESULT_FAILURE;
    }

    cipher_second.resize(cipher_second_len);
    TestCtx::printHex("cipher_second", cipher_second);

    SEC_PRINT("---------------------\n");

    //check if results match
    if (cipher_first != cipher_second) {
        SEC_LOG_ERROR("Results do not match");
        return SEC_RESULT_FAILURE;
    }

    return SEC_RESULT_SUCCESS;
}

static Sec_Result macCheck(Sec_ProcessorHandle* processorHandle, Sec_MacAlgorithm alg, SEC_OBJECTID id_first,
        SEC_OBJECTID id_second) {
    std::vector<SEC_BYTE> clear = TestCtx::random(256);
    TestCtx::printHex("clear", clear);

    std::vector<SEC_BYTE> mac_first;
    mac_first.resize(SEC_MAC_MAX_LEN);
    SEC_SIZE mac_first_len;
    if (SecMac_SingleInputId(processorHandle, alg, id_first, clear.data(), clear.size(), mac_first.data(),
                &mac_first_len) != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecMac_SingleInputId failed");
        return SEC_RESULT_FAILURE;
    }

    mac_first.resize(mac_first_len);
    TestCtx::printHex("mac_first", mac_first);

    std::vector<SEC_BYTE> mac_second;
    mac_second.resize(SEC_MAC_MAX_LEN);
    SEC_SIZE mac_second_len;
    if (SecMac_SingleInputId(processorHandle, alg, id_first, clear.data(), clear.size(), mac_second.data(),
                &mac_second_len) != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecMac_SingleInputId failed");
        return SEC_RESULT_FAILURE;
    }

    mac_second.resize(mac_second_len);
    TestCtx::printHex("macSecApi", mac_second);

    //check if results match
    if (mac_first != mac_second) {
        SEC_LOG_ERROR("Results do not match");
        return SEC_RESULT_FAILURE;
    }

    return SEC_RESULT_SUCCESS;
}

Sec_Result testStore(SEC_BOOL encrypt, SEC_BOOL mac) {
    TestCtx ctx;

    if (ctx.init() != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    std::vector<SEC_BYTE> data = TestCtx::random(20);
    TestCtx::printHex("data: ", data);

    //fill header
    SecUtils_KeyStoreHeader keystore_header;
    if (SecUtils_FillKeyStoreUserHeader(ctx.proc(), &keystore_header, SEC_KEYCONTAINER_RAW_HMAC_160) !=
            SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecUtils_FillKeyStoreUserHeader failed");
        return SEC_RESULT_FAILURE;
    }

    //write store
    std::vector<SEC_BYTE> store;
    store.resize(SEC_KEYCONTAINER_MAX_LEN);
    Sec_Result result = SecStore_StoreData(ctx.proc(), encrypt, mac, (SEC_BYTE*) SEC_UTILS_KEYSTORE_MAGIC, // NOLINT
            &keystore_header, sizeof(keystore_header), data.data(), data.size(), store.data(), store.size());
    if (result != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecStore_StoreData failed");
        return SEC_RESULT_FAILURE;
    }

    store.resize(SecStore_GetStoreLen(store.data()));
    TestCtx::printHex("store: ", store);

    //read from store
    SecUtils_KeyStoreHeader keystore_header2;
    std::vector<SEC_BYTE> extracted_data;
    extracted_data.resize(SEC_KEYCONTAINER_MAX_LEN);
    if (SecStore_RetrieveData(ctx.proc(), mac, &keystore_header2, sizeof(keystore_header2), extracted_data.data(),
                extracted_data.size(), store.data(), store.size()) != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecStore_RetrieveData failed");
        return SEC_RESULT_FAILURE;
    }

    extracted_data.resize(SecStore_GetDataLen(store.data()));
    TestCtx::printHex("extracted_data: ", extracted_data);

    if (data != extracted_data) {
        SEC_LOG_ERROR("Extracted data does not match what was put into the store");
        return SEC_RESULT_FAILURE;
    }

    return SEC_RESULT_SUCCESS;
}

Sec_Result testStoreProvision(SEC_OBJECTID id, SEC_BOOL encrypt, SEC_BOOL mac) {
    TestCtx ctx;

    if (ctx.init() != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    std::vector<SEC_BYTE> data = TestCtx::random(20);
    TestCtx::printHex("data: ", data);

    //fill header
    SecUtils_KeyStoreHeader keystore_header;
    if (SecUtils_FillKeyStoreUserHeader(ctx.proc(), &keystore_header, SEC_KEYCONTAINER_RAW_HMAC_160) !=
            SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecUtils_FillKeyStoreUserHeader failed");
        return SEC_RESULT_FAILURE;
    }

    //write store
    std::vector<SEC_BYTE> store;
    store.resize(SEC_KEYCONTAINER_MAX_LEN);
    if (SecStore_StoreData(ctx.proc(), encrypt, mac, (SEC_BYTE*) SEC_UTILS_KEYSTORE_MAGIC, &keystore_header, // NOLINT
                sizeof(keystore_header), data.data(), data.size(), store.data(), store.size()) !=
            SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecStore_StoreData failed");
        return SEC_RESULT_FAILURE;
    }
    store.resize(SecStore_GetStoreLen(store.data()));
    TestCtx::printHex("store: ", store);

    //provision store
    if (SecKey_Provision(ctx.proc(), id, SEC_STORAGELOC_RAM_SOFT_WRAPPED, SEC_KEYCONTAINER_STORE, store.data(),
                store.size()) != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecKey_Provision failed");
        return SEC_RESULT_FAILURE;
    }

    return SEC_RESULT_SUCCESS;
}

Sec_Result testKeyProvision(SEC_OBJECTID id, TestKey key, TestKc kc, Sec_StorageLoc loc) {
    TestCtx ctx;
    if (ctx.init() != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    if (ctx.provisionKey(id, loc, key, kc) == nullptr) {
        SEC_LOG_ERROR("ctx.provisionKey failed");
        return SEC_RESULT_FAILURE;
    }

    return SEC_RESULT_SUCCESS;
}

Sec_Result testKeyProvisionDouble(SEC_OBJECTID id, TestKey key, TestKc kc, Sec_StorageLoc loc, TestKey key2, TestKc kc2,
        Sec_StorageLoc loc2) {
    TestCtx ctx;
    if (ctx.init() != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    Sec_KeyHandle* keyHandle = ctx.provisionKey(id, loc, key, kc);
    if (keyHandle == nullptr) {
        SEC_LOG_ERROR("ctx.provisionKey failed");
        return SEC_RESULT_FAILURE;
    }

    ctx.releaseKey(keyHandle);

    keyHandle = ctx.provisionKey(SEC_OBJECTID_USER_BASE, loc2, key2, kc2);
    if (keyHandle == nullptr) {
        SEC_LOG_ERROR("ctx.provisionKey failed");
        return SEC_RESULT_FAILURE;
    }

    return SEC_RESULT_SUCCESS;
}

Sec_Result testKeyGetKeyInfo(SEC_OBJECTID id, TestKey key, TestKc kc, Sec_StorageLoc loc) {
    TestCtx ctx;
    if (ctx.init() != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    Sec_KeyHandle* keyHandle = ctx.provisionKey(id, loc, key, kc);
    if (keyHandle == nullptr) {
        SEC_LOG_ERROR("ctx.provisionKey failed");
        return SEC_RESULT_FAILURE;
    }

    Sec_KeyType kt = SecKey_GetKeyType(keyHandle);
    if (kt < 0 || kt >= SEC_KEYTYPE_NUM) {
        SEC_LOG_ERROR("Invalid key type");
        return SEC_RESULT_FAILURE;
    }

    if (SecKey_GetKeyLen(keyHandle) == 0) {
        SEC_LOG_ERROR("Invalid key length");
        return SEC_RESULT_FAILURE;
    }

    if (ctx.proc() != SecKey_GetProcessor(keyHandle)) {
        SEC_LOG_ERROR("SecKey_GetProcessor failed");
        return SEC_RESULT_FAILURE;
    }

    return SEC_RESULT_SUCCESS;
}

Sec_Result testKeyNoSha(SEC_OBJECTID id, TestKey key, TestKc kc) {
    TestCtx ctx;
    if (ctx.init("/tmp/sec_api_test_global", "/tmp/sec_api_test_app") != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    Sec_KeyHandle* keyHandle = ctx.provisionKey(id, SEC_STORAGELOC_FILE, key, kc);
    if (keyHandle == nullptr) {
        SEC_LOG_ERROR("ctx.provisionKey failed");
        return SEC_RESULT_FAILURE;
    }

    ctx.releaseKey(keyHandle);

    char file_name_verification[SEC_MAX_FILE_PATH_LEN];
    snprintf(file_name_verification, sizeof(file_name_verification), "%s" SEC_VERIFICATION_FILENAME_PATTERN,
            "/tmp/sec_api_test_app/", id);
    SecUtils_RmFile(file_name_verification);
    if (ctx.getKey(id) != nullptr) {
        SEC_LOG_ERROR("ctx.getKey was supposed to fail but didn't");
        return SEC_RESULT_FAILURE;
    }

    return SEC_RESULT_SUCCESS;
}

struct ProvisionThreadArgs {
    Sec_ProcessorHandle* proc;
    SEC_OBJECTID object_id;
    ProvKey* prov;
    Sec_Result result;
};

static void* provisionThread(void* arg) {
    auto* args = static_cast<ProvisionThreadArgs*>(arg);
    args->result = SecKey_Provision(args->proc, args->object_id, SEC_STORAGELOC_FILE, args->prov->kc,
            args->prov->key.data(), args->prov->key.size());
    return nullptr;
}

// Callers provision keys from threads with 64 KB stacks, so SecKey_Provision must leave most of that to them. The
// thread gets a larger, pattern-filled stack, so exceeding the limit is reported instead of crashing the tests.
struct UmaskGuard {
    mode_t old_mask;

    ~UmaskGuard() {
        umask(old_mask);
    }
};

Sec_Result testKeyProvisionSocRawFileMode() {
    TestCtx ctx;
    if (ctx.init("/tmp/sec_api_test_global", "/tmp/sec_api_test_app") != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    const SEC_OBJECTID id = SEC_OBJECTID_NETFLIX_KDE;
    std::shared_ptr<ProvKey> prov(TestCreds::getKey(TESTKEY_AES128, TESTKC_RAW, id));
    if (!prov) {
        SEC_LOG_ERROR("TestCreds::getKey failed");
        return SEC_RESULT_FAILURE;
    }

    char raw_file[SEC_MAX_FILE_PATH_LEN];
    snprintf(raw_file, sizeof(raw_file), "%s" SEC_OBJECTID_PATTERN "_raw.key", "/tmp/sec_api_test_app/", id);

    // The raw file holds the key in the clear, so only its owner may read it, even with the most permissive umask. The
    // second round replaces a raw file that an older build left readable by everyone.
    UmaskGuard guard{umask(0)};
    for (int round = 0; round < 2; ++round) {
        struct stat st;
        if (SecKey_Provision(ctx.proc(), id, SEC_STORAGELOC_FILE, prov->kc, prov->key.data(), prov->key.size()) !=
                        SEC_RESULT_SUCCESS ||
                lstat(raw_file, &st) != 0) {
            SEC_LOG_ERROR("Could not provision the raw key file, errno: %d", errno);
            SecKey_Delete(ctx.proc(), id);
            return SEC_RESULT_FAILURE;
        }

        if ((st.st_mode & 07777) != 0600) {
            SEC_LOG_ERROR("The raw key file has mode %o, expected 600", static_cast<unsigned>(st.st_mode & 07777));
            SecKey_Delete(ctx.proc(), id);
            return SEC_RESULT_FAILURE;
        }

        if (round == 0 && chmod(raw_file, 0666) != 0) {
            SEC_LOG_ERROR("chmod failed, errno: %d", errno);
            SecKey_Delete(ctx.proc(), id);
            return SEC_RESULT_FAILURE;
        }
    }

    return SecKey_Delete(ctx.proc(), id);
}

Sec_Result testWriteNewFileMode() {
    const char* file_name = "/tmp/sec_api_test_new_file";
    std::vector<SEC_BYTE> data(16, 0x5a);
    unlink(file_name);

    // The mode must be 0600 whatever the umask adds or removes.
    for (mode_t mask : {static_cast<mode_t>(0), static_cast<mode_t>(0400), static_cast<mode_t>(0777)}) {
        Sec_Result result;
        {
            UmaskGuard guard{umask(mask)};
            result = SecUtils_WriteNewFile(file_name, data.data(), data.size());
        }

        struct stat st;
        bool mode_ok = lstat(file_name, &st) == 0 && (st.st_mode & 07777) == 0600;
        unlink(file_name);
        if (result != SEC_RESULT_SUCCESS || !mode_ok) {
            SEC_LOG_ERROR("SecUtils_WriteNewFile failed or set the wrong mode with umask %o",
                    static_cast<unsigned>(mask));
            return SEC_RESULT_FAILURE;
        }
    }

    return SEC_RESULT_SUCCESS;
}

Sec_Result testKeyDeleteRemovesUnreadableExportedKey(SEC_OBJECTID id) {
    TestCtx ctx;
    if (ctx.init("/tmp/sec_api_test_global", "/tmp/sec_api_test_app") != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    std::shared_ptr<ProvKey> prov(TestCreds::getKey(TESTKEY_AES128, TESTKC_RAW, id));
    if (!prov) {
        SEC_LOG_ERROR("TestCreds::getKey failed");
        return SEC_RESULT_FAILURE;
    }

    char key_file[SEC_MAX_FILE_PATH_LEN];
    snprintf(key_file, sizeof(key_file), "%s" SEC_OBJECTID_PATTERN ".key", "/tmp/sec_api_test_app/", id);
    if (SecKey_Provision(ctx.proc(), id, SEC_STORAGELOC_FILE, prov->kc, prov->key.data(), prov->key.size()) !=
                    SEC_RESULT_SUCCESS ||
            chmod(key_file, 0) != 0) {
        SEC_LOG_ERROR("Could not set up the unreadable exported key");
        SecKey_Delete(ctx.proc(), id);
        return SEC_RESULT_FAILURE;
    }

    Sec_Result result = SecKey_Delete(ctx.proc(), id);
    struct stat st;
    bool left = lstat(key_file, &st) == 0;
    unlink(key_file);
    if (result != SEC_RESULT_SUCCESS || left) {
        SEC_LOG_ERROR("SecKey_Delete left or did not report the unreadable exported key, result %d", result);
        return SEC_RESULT_FAILURE;
    }

    return SEC_RESULT_SUCCESS;
}

Sec_Result testKeyDeleteSocHardLinkedTmp() {
    TestCtx ctx;
    if (ctx.init("/tmp/sec_api_test_global", "/tmp/sec_api_test_app") != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    const SEC_OBJECTID id = SEC_OBJECTID_NETFLIX_KDE;
    std::shared_ptr<ProvKey> prov(TestCreds::getKey(TESTKEY_AES128, TESTKC_RAW, id));
    if (!prov) {
        SEC_LOG_ERROR("TestCreds::getKey failed");
        return SEC_RESULT_FAILURE;
    }

    char raw_file[SEC_MAX_FILE_PATH_LEN];
    snprintf(raw_file, sizeof(raw_file), "%s" SEC_OBJECTID_PATTERN "_raw.key", "/tmp/sec_api_test_app/", id);
    char tmp_file[SEC_MAX_FILE_PATH_LEN];
    snprintf(tmp_file, sizeof(tmp_file), "%s" SEC_OBJECTID_PATTERN "_raw.key.tmp", "/tmp/sec_api_test_app/", id);

    // rename does nothing if both names are the same file, so the raw key must not be left behind, wiped or not.
    if (SecKey_Provision(ctx.proc(), id, SEC_STORAGELOC_FILE, prov->kc, prov->key.data(), prov->key.size()) !=
                    SEC_RESULT_SUCCESS ||
            link(raw_file, tmp_file) != 0) {
        SEC_LOG_ERROR("Could not set up the hard link, errno: %d", errno);
        SecKey_Delete(ctx.proc(), id);
        return SEC_RESULT_FAILURE;
    }

    Sec_Result result = SecKey_Delete(ctx.proc(), id);
    struct stat st;
    bool left = lstat(raw_file, &st) == 0 || lstat(tmp_file, &st) == 0;
    unlink(raw_file);
    unlink(tmp_file);
    if (result != SEC_RESULT_SUCCESS || left) {
        SEC_LOG_ERROR("SecKey_Delete left or did not report the hard-linked raw key, result %d", result);
        return SEC_RESULT_FAILURE;
    }

    return SEC_RESULT_SUCCESS;
}

Sec_Result testKeyProvisionStackUsage(SEC_OBJECTID id) {
    const size_t stack_size = 512 * 1024;
    const size_t max_used = 32 * 1024;
    const SEC_BYTE pattern = 0xa5;

    TestCtx ctx;
    if (ctx.init("/tmp/sec_api_test_global", "/tmp/sec_api_test_app") != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    std::shared_ptr<ProvKey> prov(TestCreds::getKey(TESTKEY_AES128, TESTKC_RAW, id));
    if (!prov) {
        SEC_LOG_ERROR("TestCreds::getKey failed");
        return SEC_RESULT_FAILURE;
    }

    void* memory = nullptr;
    if (posix_memalign(&memory, 64 * 1024, stack_size) != 0) {
        SEC_LOG_ERROR("posix_memalign failed");
        return SEC_RESULT_FAILURE;
    }
    std::shared_ptr<void> stack(memory, free);
    memset(memory, pattern, stack_size);

    ProvisionThreadArgs args = {ctx.proc(), id, prov.get(), SEC_RESULT_FAILURE};
    pthread_attr_t attr;
    pthread_t thread;
    pthread_attr_init(&attr);
    bool started = pthread_attr_setstack(&attr, memory, stack_size) == 0 &&
                   pthread_create(&thread, &attr, provisionThread, &args) == 0;
    pthread_attr_destroy(&attr);
    if (!started) {
        SEC_LOG_ERROR("Could not start the provisioning thread");
        return SEC_RESULT_FAILURE;
    }
    pthread_join(thread, nullptr);

    SecKey_Delete(ctx.proc(), id);
    if (args.result != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecKey_Provision failed");
        return SEC_RESULT_FAILURE;
    }

    // The stack grows down, so the untouched part is at the start of the buffer.
    const auto* bytes = static_cast<const SEC_BYTE*>(memory);
    size_t unused = 0;
    while (unused < stack_size && bytes[unused] == pattern)
        ++unused;

    if (stack_size - unused > max_used) {
        SEC_LOG_ERROR("SecKey_Provision used %zu bytes of stack, limit %zu", stack_size - unused, max_used);
        return SEC_RESULT_FAILURE;
    }

    return SEC_RESULT_SUCCESS;
}

#if ENABLE_SOC_PROVISION_WIDEVINE
static bool rawKeyFileMatches(const char* file_name, const std::vector<SEC_BYTE>& expected) {
    std::vector<SEC_BYTE> raw(SEC_KEYCONTAINER_MAX_LEN);
    SEC_SIZE raw_len = 0;
    return SecUtils_ReadFile(file_name, raw.data(), raw.size(), &raw_len) == SEC_RESULT_SUCCESS &&
           raw_len == expected.size() && memcmp(raw.data(), expected.data(), raw_len) == 0;
}

Sec_Result testKeyProvisionSocKeepsExportedAndRaw() {
    TestCtx ctx;
    if (ctx.init("/tmp/sec_api_test_global", "/tmp/sec_api_test_app") != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    std::shared_ptr<ProvKey> prov(TestCreds::getKey(TESTKEY_RSA2048_SGN_PRIV, TESTKC_RAW, SEC_OBJECTID_WV_KEY));
    if (!prov) {
        SEC_LOG_ERROR("TestCreds::getKey failed");
        return SEC_RESULT_FAILURE;
    }

    // TA provisioning reads this exact file name.
    const SEC_OBJECTID wv_key_id = SEC_OBJECTID_WV_KEY;
    char raw_file[SEC_MAX_FILE_PATH_LEN];
    snprintf(raw_file, sizeof(raw_file), "%s" SEC_OBJECTID_PATTERN "_raw.key", "/tmp/sec_api_test_app/", wv_key_id);
    char tmp_file[SEC_MAX_FILE_PATH_LEN];
    snprintf(tmp_file, sizeof(tmp_file), "%s" SEC_OBJECTID_PATTERN "_raw.key.tmp", "/tmp/sec_api_test_app/",
            wv_key_id);

    // The exported key must still load, so a rollback to a build without TA provisioning keeps working.
    Sec_KeyHandle* keyHandle = ctx.provisionKey(SEC_OBJECTID_WV_KEY, SEC_STORAGELOC_FILE, prov->key.data(),
            prov->key.size(), prov->kc);
    if (keyHandle == nullptr) {
        SEC_LOG_ERROR("ctx.provisionKey failed");
        return SEC_RESULT_FAILURE;
    }
    ctx.releaseKey(keyHandle);

    if (!rawKeyFileMatches(raw_file, prov->key) || SecUtils_FileExists(tmp_file)) {
        SEC_LOG_ERROR("Raw key file is missing, does not match the provisioned data, or left a temporary file");
        return SEC_RESULT_FAILURE;
    }

    // A rejected provision must leave both copies untouched.
    SEC_BYTE bad[64] = {0x30, 0x82, 0xde, 0xad};
    if (SecKey_Provision(ctx.proc(), SEC_OBJECTID_WV_KEY, SEC_STORAGELOC_FILE, prov->kc, bad, sizeof(bad)) ==
            SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecKey_Provision was supposed to fail but didn't");
        return SEC_RESULT_FAILURE;
    }

    if (!rawKeyFileMatches(raw_file, prov->key)) {
        SEC_LOG_ERROR("Raw key file was changed by a failed provision");
        return SEC_RESULT_FAILURE;
    }

    keyHandle = ctx.getKey(SEC_OBJECTID_WV_KEY);
    if (keyHandle == nullptr) {
        SEC_LOG_ERROR("Exported key was changed by a failed provision");
        return SEC_RESULT_FAILURE;
    }
    ctx.releaseKey(keyHandle);

    // TA provisioning reads from app_dir, so RAM storage must be rejected without touching the stored copies.
    if (SecKey_Provision(ctx.proc(), SEC_OBJECTID_WV_KEY, SEC_STORAGELOC_RAM, prov->kc, prov->key.data(),
                prov->key.size()) == SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecKey_Provision to RAM was supposed to fail for a SoC key but didn't");
        return SEC_RESULT_FAILURE;
    }

    if (!rawKeyFileMatches(raw_file, prov->key)) {
        SEC_LOG_ERROR("Raw key file was changed by a rejected RAM provision");
        return SEC_RESULT_FAILURE;
    }

    if (SecKey_Delete(ctx.proc(), SEC_OBJECTID_WV_KEY) != SEC_RESULT_SUCCESS || SecUtils_FileExists(raw_file)) {
        SEC_LOG_ERROR("SecKey_Delete did not remove the raw key file");
        return SEC_RESULT_FAILURE;
    }

    // A raw key left without its exported key, and the temporary file of an interrupted raw write, are still key
    // material: deleting them must remove both and report success.
    if (SecUtils_WriteFile(raw_file, prov->key.data(), prov->key.size()) != SEC_RESULT_SUCCESS ||
            SecUtils_WriteFile(tmp_file, prov->key.data(), prov->key.size()) != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecUtils_WriteFile failed");
        return SEC_RESULT_FAILURE;
    }

    if (SecKey_Delete(ctx.proc(), SEC_OBJECTID_WV_KEY) != SEC_RESULT_SUCCESS || SecUtils_FileExists(raw_file) ||
            SecUtils_FileExists(tmp_file)) {
        SEC_LOG_ERROR("SecKey_Delete did not remove a leftover raw key");
        return SEC_RESULT_FAILURE;
    }

    if (SecUtils_WriteFile(tmp_file, prov->key.data(), prov->key.size()) != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecUtils_WriteFile failed");
        return SEC_RESULT_FAILURE;
    }

    if (SecKey_Delete(ctx.proc(), SEC_OBJECTID_WV_KEY) != SEC_RESULT_SUCCESS || SecUtils_FileExists(tmp_file)) {
        SEC_LOG_ERROR("SecKey_Delete did not report/remove a temporary raw key");
        return SEC_RESULT_FAILURE;
    }

    return SEC_RESULT_SUCCESS;
}

// Removes the injected obstruction and the key even when a check fails, so later tests start clean.
struct RawKeyObstructionGuard {
    Sec_ProcessorHandle* proc;
    SEC_OBJECTID object_id;
    const char* blocker;

    ~RawKeyObstructionGuard() {
        if (blocker != nullptr) {
            rmdir(blocker);
            SecKey_Delete(proc, object_id);
        }
    }
};

Sec_Result testKeyProvisionSocRawWriteFailure() {
    TestCtx ctx;
    if (ctx.init("/tmp/sec_api_test_global", "/tmp/sec_api_test_app") != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    std::shared_ptr<ProvKey> prov(TestCreds::getKey(TESTKEY_RSA2048_SGN_PRIV, TESTKC_RAW, SEC_OBJECTID_WV_KEY));
    if (!prov) {
        SEC_LOG_ERROR("TestCreds::getKey failed");
        return SEC_RESULT_FAILURE;
    }

    const SEC_OBJECTID wv_key_id = SEC_OBJECTID_WV_KEY;
    char key_file[SEC_MAX_FILE_PATH_LEN];
    snprintf(key_file, sizeof(key_file), "%s" SEC_OBJECTID_PATTERN ".key", "/tmp/sec_api_test_app/", wv_key_id);
    char raw_file[SEC_MAX_FILE_PATH_LEN];
    snprintf(raw_file, sizeof(raw_file), "%s" SEC_OBJECTID_PATTERN "_raw.key", "/tmp/sec_api_test_app/", wv_key_id);
    char tmp_file[SEC_MAX_FILE_PATH_LEN];
    snprintf(tmp_file, sizeof(tmp_file), "%s" SEC_OBJECTID_PATTERN "_raw.key.tmp", "/tmp/sec_api_test_app/",
            wv_key_id);

    SecKey_Delete(ctx.proc(), SEC_OBJECTID_WV_KEY);
    rmdir(tmp_file); // a directory left by an interrupted run is not a key copy, so SecKey_Delete ignores it
    if (SecUtils_FileExists(key_file) || SecUtils_FileExists(raw_file) || SecUtils_FileExists(tmp_file)) {
        SEC_LOG_ERROR("Could not remove a leftover key before the test");
        return SEC_RESULT_FAILURE;
    }

    // A directory at the temporary name makes the raw write fail after the exported key has been saved. It is not a
    // key copy, so replacing the key does not see it as a leftover that must be deleted.
    if (mkdir(tmp_file, 0700) != 0) {
        SEC_LOG_ERROR("mkdir failed, errno: %d", errno);
        return SEC_RESULT_FAILURE;
    }
    RawKeyObstructionGuard guard{ctx.proc(), SEC_OBJECTID_WV_KEY, tmp_file};

    if (SecKey_Provision(ctx.proc(), SEC_OBJECTID_WV_KEY, SEC_STORAGELOC_FILE, prov->kc, prov->key.data(),
                prov->key.size()) == SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecKey_Provision was supposed to fail when the raw key could not be written");
        return SEC_RESULT_FAILURE;
    }

    if (SecUtils_FileExists(raw_file)) {
        SEC_LOG_ERROR("A raw key was published although writing it failed");
        return SEC_RESULT_FAILURE;
    }

    // The exported key stays, so the device keeps working and a rollback to a build without TA provisioning works.
    Sec_KeyHandle* keyHandle = ctx.getKey(SEC_OBJECTID_WV_KEY);
    if (keyHandle == nullptr) {
        SEC_LOG_ERROR("The exported key is not loadable after the raw write failed");
        return SEC_RESULT_FAILURE;
    }
    ctx.releaseKey(keyHandle);

    if (rmdir(tmp_file) != 0) {
        SEC_LOG_ERROR("rmdir failed, errno: %d", errno);
        return SEC_RESULT_FAILURE;
    }
    guard.blocker = nullptr;

    if (SecKey_Delete(ctx.proc(), SEC_OBJECTID_WV_KEY) != SEC_RESULT_SUCCESS || SecUtils_FileExists(key_file) ||
            SecUtils_FileExists(raw_file) || SecUtils_FileExists(tmp_file)) {
        SEC_LOG_ERROR("SecKey_Delete did not remove the exported key once the obstruction was cleared");
        return SEC_RESULT_FAILURE;
    }

    return SEC_RESULT_SUCCESS;
}

static const char* const LONG_APP_DIR_BASE = "/tmp/sec_api_test_long_app/";

// Builds a directory path of exactly `length` characters, trailing separator included, under LONG_APP_DIR_BASE.
// Components stay well below NAME_MAX; the processor creates the directories.
static std::string longAppDirOfLength(size_t length) {
    std::string path = LONG_APP_DIR_BASE;
    while (path.size() < length) {
        size_t remaining = length - path.size();
        size_t component = remaining - 1;
        if (component > 200)
            component = remaining - 201 >= 2 ? 200 : 150;
        path.append(component, 'd');
        path += '/';
    }
    return path;
}

// Removes every file in the long app_dir and then the directory chain, even when a check fails.
struct LongAppDirGuard {
    std::string dir;

    ~LongAppDirGuard() {
        DIR* d = opendir(dir.c_str());
        if (d != nullptr) {
            struct dirent* entry;
            while ((entry = readdir(d)) != nullptr) { // NOLINT
                std::string name = entry->d_name;
                if (name != "." && name != "..")
                    unlink((dir + name).c_str());
            }
            closedir(d);
        }

        std::string path = dir;
        while (path.size() > strlen(LONG_APP_DIR_BASE)) {
            path.pop_back(); // trailing separator
            rmdir(path.c_str());
            path.erase(path.find_last_of('/') + 1);
        }
        rmdir(LONG_APP_DIR_BASE);
    }
};

static bool readKeyFile(const char* file_name, std::vector<SEC_BYTE>& contents) {
    contents.resize(SEC_KEYCONTAINER_MAX_LEN);
    SEC_SIZE len = 0;
    if (SecUtils_ReadFile(file_name, contents.data(), contents.size(), &len) != SEC_RESULT_SUCCESS)
        return false;
    contents.resize(len);
    return true;
}

Sec_Result testKeyRawKeyPathTooLong() {
    // The longest app_dir whose raw key path still fits: the temporary path then truncates to the raw key path.
    const size_t raw_suffix_len = 16 + strlen("_raw.key");
    LongAppDirGuard dir_guard{longAppDirOfLength(SEC_MAX_FILE_PATH_LEN - 1 - raw_suffix_len)};
    const char* app_dir = dir_guard.dir.c_str();

    std::shared_ptr<ProvKey> prov(TestCreds::getKey(TESTKEY_RSA2048_SGN_PRIV, TESTKC_RAW, SEC_OBJECTID_WV_KEY));
    if (!prov) {
        SEC_LOG_ERROR("TestCreds::getKey failed");
        return SEC_RESULT_FAILURE;
    }

    // A key pair as stored by a build without the path checks: provision it in the default app_dir, keep its files.
    const SEC_OBJECTID wv_key_id = SEC_OBJECTID_WV_KEY;
    static const char* const suffixes[] = {".key", ".keyinfo", ".sha", "_raw.key"};
    const size_t num_files = sizeof(suffixes) / sizeof(suffixes[0]);
    const size_t raw_index = num_files - 1;
    std::vector<std::vector<SEC_BYTE>> pair(num_files);
    {
        TestCtx ctx;
        if (ctx.init("/tmp/sec_api_test_global", "/tmp/sec_api_test_app") != SEC_RESULT_SUCCESS) {
            SEC_LOG_ERROR("TestCtx.init failed");
            return SEC_RESULT_FAILURE;
        }

        bool stored = SecKey_Provision(ctx.proc(), SEC_OBJECTID_WV_KEY, SEC_STORAGELOC_FILE, prov->kc,
                              prov->key.data(), prov->key.size()) == SEC_RESULT_SUCCESS;
        for (size_t i = 0; stored && i < num_files; ++i) {
            char path[SEC_MAX_FILE_PATH_LEN];
            snprintf(path, sizeof(path), "%s" SEC_OBJECTID_PATTERN "%s", "/tmp/sec_api_test_app/", wv_key_id,
                    suffixes[i]);
            stored = readKeyFile(path, pair[i]);
        }

        SecKey_Delete(ctx.proc(), SEC_OBJECTID_WV_KEY);
        if (!stored) {
            SEC_LOG_ERROR("Could not store the key pair in the default app_dir");
            return SEC_RESULT_FAILURE;
        }
    }

    char paths[num_files][SEC_MAX_FILE_PATH_LEN];
    for (size_t i = 0; i < num_files; ++i) {
        int len = snprintf(paths[i], sizeof(paths[i]), "%s" SEC_OBJECTID_PATTERN "%s", app_dir, wv_key_id,
                suffixes[i]);
        if (len < 0 || len >= static_cast<int>(sizeof(paths[i])) ||
                (i == raw_index && len != static_cast<int>(sizeof(paths[i])) - 1)) {
            SEC_LOG_ERROR("Unexpected path lengths for the long app_dir");
            return SEC_RESULT_FAILURE;
        }
    }
    const char* key_file = paths[0];
    const char* raw_file = paths[raw_index];

    TestCtx ctx;
    if (ctx.init("/tmp/sec_api_test_global", app_dir) != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    // A new key whose raw copy cannot be written safely must be rejected before any file is written.
    if (SecKey_Provision(ctx.proc(), SEC_OBJECTID_WV_KEY, SEC_STORAGELOC_FILE, prov->kc, prov->key.data(),
                prov->key.size()) == SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecKey_Provision was supposed to fail when the raw key paths do not fit");
        return SEC_RESULT_FAILURE;
    }

    for (size_t i = 0; i < num_files; ++i) {
        if (SecUtils_FileExists(paths[i])) {
            SEC_LOG_ERROR("SecKey_Provision wrote the %s file although the raw key paths do not fit", suffixes[i]);
            return SEC_RESULT_FAILURE;
        }
    }

    for (size_t i = 0; i < num_files; ++i) {
        if (SecUtils_WriteFile(paths[i], pair[i].data(), pair[i].size()) != SEC_RESULT_SUCCESS) {
            SEC_LOG_ERROR("SecUtils_WriteFile failed");
            return SEC_RESULT_FAILURE;
        }
    }

    Sec_KeyHandle* keyHandle = ctx.getKey(SEC_OBJECTID_WV_KEY);
    if (keyHandle == nullptr) {
        SEC_LOG_ERROR("The existing key pair is not loadable from the long app_dir");
        return SEC_RESULT_FAILURE;
    }
    ctx.releaseKey(keyHandle);

    // Replacing the pair must fail before either copy changes, or TA provisioning and a rollback would use
    // different keys.
    if (SecKey_Provision(ctx.proc(), SEC_OBJECTID_WV_KEY, SEC_STORAGELOC_FILE, prov->kc, prov->key.data(),
                prov->key.size()) == SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecKey_Provision was supposed to fail when replacing a pair whose raw key paths do not fit");
        return SEC_RESULT_FAILURE;
    }

    for (size_t i = 0; i < num_files; ++i) {
        if (!rawKeyFileMatches(paths[i], pair[i])) {
            SEC_LOG_ERROR("SecKey_Provision changed the %s file of the existing pair", suffixes[i]);
            return SEC_RESULT_FAILURE;
        }
    }

    // The raw key cannot be retracted atomically, so deleting must fail and leave both copies intact rather than
    // wiping the raw key in place.
    if (SecKey_Delete(ctx.proc(), SEC_OBJECTID_WV_KEY) == SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecKey_Delete was supposed to fail for a raw key it cannot retract");
        return SEC_RESULT_FAILURE;
    }

    for (size_t i = 0; i < num_files; ++i) {
        if (!rawKeyFileMatches(paths[i], pair[i])) {
            SEC_LOG_ERROR("SecKey_Delete changed the %s file of the existing pair", suffixes[i]);
            return SEC_RESULT_FAILURE;
        }
    }

    // Without the raw key, the exported key at this path can still be deleted.
    if (unlink(raw_file) != 0) {
        SEC_LOG_ERROR("unlink failed, errno: %d", errno);
        return SEC_RESULT_FAILURE;
    }

    if (SecKey_Delete(ctx.proc(), SEC_OBJECTID_WV_KEY) != SEC_RESULT_SUCCESS || SecUtils_FileExists(key_file)) {
        SEC_LOG_ERROR("SecKey_Delete did not remove the exported key");
        return SEC_RESULT_FAILURE;
    }

    // Ordinary keys are unaffected in the same app_dir.
    std::shared_ptr<ProvKey> aes(TestCreds::getKey(TESTKEY_AES128, TESTKC_RAW, SEC_OBJECTID_USER_BASE));
    if (!aes) {
        SEC_LOG_ERROR("TestCreds::getKey failed");
        return SEC_RESULT_FAILURE;
    }

    const SEC_OBJECTID user_id = SEC_OBJECTID_USER_BASE;
    char user_key_file[SEC_MAX_FILE_PATH_LEN];
    snprintf(user_key_file, sizeof(user_key_file), "%s" SEC_OBJECTID_PATTERN ".key", app_dir, user_id);
    if (SecKey_Provision(ctx.proc(), SEC_OBJECTID_USER_BASE, SEC_STORAGELOC_FILE, aes->kc, aes->key.data(),
                aes->key.size()) != SEC_RESULT_SUCCESS ||
            !SecUtils_FileExists(user_key_file)) {
        SEC_LOG_ERROR("SecKey_Provision failed for an ordinary key");
        return SEC_RESULT_FAILURE;
    }

    if (SecKey_Delete(ctx.proc(), SEC_OBJECTID_USER_BASE) != SEC_RESULT_SUCCESS ||
            SecUtils_FileExists(user_key_file)) {
        SEC_LOG_ERROR("SecKey_Delete failed for an ordinary key");
        return SEC_RESULT_FAILURE;
    }

    return SEC_RESULT_SUCCESS;
}

// Removes whatever a failed check leaves at the raw key names, including files SecKey_Delete does not find.
struct RawKeyFilesGuard {
    Sec_ProcessorHandle* proc;
    SEC_OBJECTID object_id;
    const char* raw_file;
    const char* tmp_file;

    ~RawKeyFilesGuard() {
        unlink(raw_file);
        unlink(tmp_file);
        SecKey_Delete(proc, object_id);
    }
};

static bool pathExists(const char* path) {
    struct stat st;
    return lstat(path, &st) == 0;
}

Sec_Result testKeyDeleteRemovesUnreadableRawKey() {
    TestCtx ctx;
    if (ctx.init("/tmp/sec_api_test_global", "/tmp/sec_api_test_app") != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    std::shared_ptr<ProvKey> prov(TestCreds::getKey(TESTKEY_RSA2048_SGN_PRIV, TESTKC_RAW, SEC_OBJECTID_WV_KEY));
    if (!prov) {
        SEC_LOG_ERROR("TestCreds::getKey failed");
        return SEC_RESULT_FAILURE;
    }

    const SEC_OBJECTID wv_key_id = SEC_OBJECTID_WV_KEY;
    char raw_file[SEC_MAX_FILE_PATH_LEN];
    snprintf(raw_file, sizeof(raw_file), "%s" SEC_OBJECTID_PATTERN "_raw.key", "/tmp/sec_api_test_app/", wv_key_id);
    char tmp_file[SEC_MAX_FILE_PATH_LEN];
    snprintf(tmp_file, sizeof(tmp_file), "%s" SEC_OBJECTID_PATTERN "_raw.key.tmp", "/tmp/sec_api_test_app/",
            wv_key_id);
    RawKeyFilesGuard guard{ctx.proc(), SEC_OBJECTID_WV_KEY, raw_file, tmp_file};

    // Neither copy may survive a successful delete just because it cannot be opened for reading.
    for (const char* unreadable : {raw_file, tmp_file}) {
        if (SecKey_Provision(ctx.proc(), SEC_OBJECTID_WV_KEY, SEC_STORAGELOC_FILE, prov->kc, prov->key.data(),
                    prov->key.size()) != SEC_RESULT_SUCCESS ||
                (unreadable == tmp_file && SecUtils_WriteFile(tmp_file, prov->key.data(), prov->key.size()) !=
                                                   SEC_RESULT_SUCCESS) ||
                chmod(unreadable, 0) != 0) {
            SEC_LOG_ERROR("Could not set up the unreadable file %s", unreadable);
            return SEC_RESULT_FAILURE;
        }

        if (SecKey_Delete(ctx.proc(), SEC_OBJECTID_WV_KEY) != SEC_RESULT_SUCCESS || pathExists(raw_file) ||
                pathExists(tmp_file)) {
            SEC_LOG_ERROR("SecKey_Delete left or did not report the unreadable file %s", unreadable);
            return SEC_RESULT_FAILURE;
        }
    }

    return SEC_RESULT_SUCCESS;
}

Sec_Result testKeyProvisionSocReplacesTmpSymlink() {
    TestCtx ctx;
    if (ctx.init("/tmp/sec_api_test_global", "/tmp/sec_api_test_app") != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    std::shared_ptr<ProvKey> prov(TestCreds::getKey(TESTKEY_RSA2048_SGN_PRIV, TESTKC_RAW, SEC_OBJECTID_WV_KEY));
    if (!prov) {
        SEC_LOG_ERROR("TestCreds::getKey failed");
        return SEC_RESULT_FAILURE;
    }

    const SEC_OBJECTID wv_key_id = SEC_OBJECTID_WV_KEY;
    char raw_file[SEC_MAX_FILE_PATH_LEN];
    snprintf(raw_file, sizeof(raw_file), "%s" SEC_OBJECTID_PATTERN "_raw.key", "/tmp/sec_api_test_app/", wv_key_id);
    char tmp_file[SEC_MAX_FILE_PATH_LEN];
    snprintf(tmp_file, sizeof(tmp_file), "%s" SEC_OBJECTID_PATTERN "_raw.key.tmp", "/tmp/sec_api_test_app/",
            wv_key_id);
    const char* other_file = "/tmp/sec_api_test_symlink_target";
    SecKey_Delete(ctx.proc(), SEC_OBJECTID_WV_KEY);
    RawKeyFilesGuard guard{ctx.proc(), SEC_OBJECTID_WV_KEY, raw_file, tmp_file};

    // A symlink at the temporary name must be replaced, not followed: neither to the raw key name, which would publish
    // a symlink to itself, nor to an unrelated file, which must not be wiped or overwritten.
    std::vector<SEC_BYTE> other(16, 0x5a);
    for (const char* target : {static_cast<const char*>(raw_file), other_file}) {
        if (SecUtils_WriteFile(other_file, other.data(), other.size()) != SEC_RESULT_SUCCESS ||
                symlink(target, tmp_file) != 0) {
            SEC_LOG_ERROR("Could not create the symlink, errno: %d", errno);
            unlink(other_file);
            return SEC_RESULT_FAILURE;
        }

        Sec_Result result = SecKey_Provision(ctx.proc(), SEC_OBJECTID_WV_KEY, SEC_STORAGELOC_FILE, prov->kc,
                prov->key.data(), prov->key.size());
        bool other_intact = rawKeyFileMatches(other_file, other);
        unlink(other_file);

        struct stat st;
        if (result != SEC_RESULT_SUCCESS || lstat(raw_file, &st) != 0 || !S_ISREG(st.st_mode) ||
                !rawKeyFileMatches(raw_file, prov->key) || pathExists(tmp_file) || !other_intact) {
            SEC_LOG_ERROR("Provisioning followed a symlink to %s at the temporary name", target);
            return SEC_RESULT_FAILURE;
        }

        if (SecKey_Delete(ctx.proc(), SEC_OBJECTID_WV_KEY) != SEC_RESULT_SUCCESS) {
            SEC_LOG_ERROR("SecKey_Delete failed");
            return SEC_RESULT_FAILURE;
        }
    }

    return SEC_RESULT_SUCCESS;
}

// Removes the directory that blocks the raw key retraction and the key, even when a check fails.
struct RetractionBlockerGuard {
    Sec_ProcessorHandle* proc;
    SEC_OBJECTID object_id;
    const char* dir;
    const char* file;

    ~RetractionBlockerGuard() {
        if (dir != nullptr) {
            unlink(file);
            rmdir(dir);
            SecKey_Delete(proc, object_id);
        }
    }
};

Sec_Result testKeyDeleteKeepsRawKeyWhenRetractionFails() {
    TestCtx ctx;
    if (ctx.init("/tmp/sec_api_test_global", "/tmp/sec_api_test_app") != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    std::shared_ptr<ProvKey> prov(TestCreds::getKey(TESTKEY_RSA2048_SGN_PRIV, TESTKC_RAW, SEC_OBJECTID_WV_KEY));
    if (!prov) {
        SEC_LOG_ERROR("TestCreds::getKey failed");
        return SEC_RESULT_FAILURE;
    }

    const SEC_OBJECTID wv_key_id = SEC_OBJECTID_WV_KEY;
    char key_file[SEC_MAX_FILE_PATH_LEN];
    snprintf(key_file, sizeof(key_file), "%s" SEC_OBJECTID_PATTERN ".key", "/tmp/sec_api_test_app/", wv_key_id);
    char raw_file[SEC_MAX_FILE_PATH_LEN];
    snprintf(raw_file, sizeof(raw_file), "%s" SEC_OBJECTID_PATTERN "_raw.key", "/tmp/sec_api_test_app/", wv_key_id);
    char tmp_file[SEC_MAX_FILE_PATH_LEN];
    snprintf(tmp_file, sizeof(tmp_file), "%s" SEC_OBJECTID_PATTERN "_raw.key.tmp", "/tmp/sec_api_test_app/",
            wv_key_id);
    char blocker_file[SEC_MAX_FILE_PATH_LEN];
    snprintf(blocker_file, sizeof(blocker_file), "%s" SEC_OBJECTID_PATTERN "_raw.key.tmp/blocker",
            "/tmp/sec_api_test_app/", wv_key_id);

    SecKey_Delete(ctx.proc(), SEC_OBJECTID_WV_KEY);
    if (SecUtils_FileExists(key_file) || SecUtils_FileExists(raw_file) || SecUtils_FileExists(tmp_file)) {
        SEC_LOG_ERROR("Could not remove a leftover key before the test");
        return SEC_RESULT_FAILURE;
    }

    std::vector<SEC_BYTE> key_contents;
    std::vector<SEC_BYTE> raw_contents;
    if (SecKey_Provision(ctx.proc(), SEC_OBJECTID_WV_KEY, SEC_STORAGELOC_FILE, prov->kc, prov->key.data(),
                prov->key.size()) != SEC_RESULT_SUCCESS ||
            !readKeyFile(key_file, key_contents) || !readKeyFile(raw_file, raw_contents)) {
        SEC_LOG_ERROR("Could not provision the key pair");
        SecKey_Delete(ctx.proc(), SEC_OBJECTID_WV_KEY);
        return SEC_RESULT_FAILURE;
    }

    // A non-empty directory at the temporary name makes renaming the raw key away fail.
    if (mkdir(tmp_file, 0700) != 0 ||
            SecUtils_WriteFile(blocker_file, prov->key.data(), 1) != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("Could not create the blocking directory, errno: %d", errno);
        rmdir(tmp_file);
        SecKey_Delete(ctx.proc(), SEC_OBJECTID_WV_KEY);
        return SEC_RESULT_FAILURE;
    }
    RetractionBlockerGuard guard{ctx.proc(), SEC_OBJECTID_WV_KEY, tmp_file, blocker_file};

    // Without a durable retraction, deleting must fail and keep both copies rather than wipe the raw key in place.
    if (SecKey_Delete(ctx.proc(), SEC_OBJECTID_WV_KEY) == SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecKey_Delete was supposed to fail when the raw key could not be retracted");
        return SEC_RESULT_FAILURE;
    }

    if (!rawKeyFileMatches(raw_file, raw_contents) || !rawKeyFileMatches(key_file, key_contents)) {
        SEC_LOG_ERROR("SecKey_Delete wiped a copy although the raw key could not be retracted");
        return SEC_RESULT_FAILURE;
    }

    // Replacing the key must fail the same way instead of storing a new exported key next to the old raw key.
    if (SecKey_Provision(ctx.proc(), SEC_OBJECTID_WV_KEY, SEC_STORAGELOC_FILE, prov->kc, prov->key.data(),
                prov->key.size()) == SEC_RESULT_SUCCESS ||
            !rawKeyFileMatches(raw_file, raw_contents) || !rawKeyFileMatches(key_file, key_contents)) {
        SEC_LOG_ERROR("Replacing the key changed a copy although the raw key could not be retracted");
        return SEC_RESULT_FAILURE;
    }

    if (unlink(blocker_file) != 0 || rmdir(tmp_file) != 0) {
        SEC_LOG_ERROR("Could not remove the blocking directory, errno: %d", errno);
        return SEC_RESULT_FAILURE;
    }
    guard.dir = nullptr;

    if (SecKey_Delete(ctx.proc(), SEC_OBJECTID_WV_KEY) != SEC_RESULT_SUCCESS || SecUtils_FileExists(key_file) ||
            SecUtils_FileExists(raw_file) || SecUtils_FileExists(tmp_file)) {
        SEC_LOG_ERROR("SecKey_Delete did not remove the key once the retraction could succeed");
        return SEC_RESULT_FAILURE;
    }

    return SEC_RESULT_SUCCESS;
}

// Gives the app_dir its mode back, and removes the key, even when a check fails.
struct AppDirModeGuard {
    Sec_ProcessorHandle* proc;
    SEC_OBJECTID object_id;
    const char* dir;
    mode_t mode;

    ~AppDirModeGuard() {
        if (dir != nullptr) {
            chmod(dir, mode);
            SecKey_Delete(proc, object_id);
        }
    }
};

Sec_Result testKeyDeleteRestoresRawKeyWhenSyncFails() {
    // Without read permission on app_dir, renaming within it still works but opening it to fsync the rename fails.
    // Root ignores the permission, so the failure cannot be injected there.
    if (geteuid() == 0) {
        SEC_PRINT("Skipping: running as root, the directory fsync failure cannot be injected\n");
        return SEC_RESULT_SUCCESS;
    }

    TestCtx ctx;
    if (ctx.init("/tmp/sec_api_test_global", "/tmp/sec_api_test_app") != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    std::shared_ptr<ProvKey> prov(TestCreds::getKey(TESTKEY_RSA2048_SGN_PRIV, TESTKC_RAW, SEC_OBJECTID_WV_KEY));
    if (!prov) {
        SEC_LOG_ERROR("TestCreds::getKey failed");
        return SEC_RESULT_FAILURE;
    }

    const char* app_dir = "/tmp/sec_api_test_app/";
    const SEC_OBJECTID wv_key_id = SEC_OBJECTID_WV_KEY;
    char key_file[SEC_MAX_FILE_PATH_LEN];
    snprintf(key_file, sizeof(key_file), "%s" SEC_OBJECTID_PATTERN ".key", app_dir, wv_key_id);
    char raw_file[SEC_MAX_FILE_PATH_LEN];
    snprintf(raw_file, sizeof(raw_file), "%s" SEC_OBJECTID_PATTERN "_raw.key", app_dir, wv_key_id);
    char tmp_file[SEC_MAX_FILE_PATH_LEN];
    snprintf(tmp_file, sizeof(tmp_file), "%s" SEC_OBJECTID_PATTERN "_raw.key.tmp", app_dir, wv_key_id);

    SecKey_Delete(ctx.proc(), SEC_OBJECTID_WV_KEY);
    std::vector<SEC_BYTE> key_contents;
    std::vector<SEC_BYTE> raw_contents;
    if (SecUtils_FileExists(tmp_file) ||
            SecKey_Provision(ctx.proc(), SEC_OBJECTID_WV_KEY, SEC_STORAGELOC_FILE, prov->kc, prov->key.data(),
                    prov->key.size()) != SEC_RESULT_SUCCESS ||
            !readKeyFile(key_file, key_contents) || !readKeyFile(raw_file, raw_contents)) {
        SEC_LOG_ERROR("Could not provision the key pair");
        SecKey_Delete(ctx.proc(), SEC_OBJECTID_WV_KEY);
        return SEC_RESULT_FAILURE;
    }

    struct stat st;
    if (stat(app_dir, &st) != 0 || chmod(app_dir, S_IWUSR | S_IXUSR) != 0) {
        SEC_LOG_ERROR("Could not change the app_dir mode, errno: %d", errno);
        SecKey_Delete(ctx.proc(), SEC_OBJECTID_WV_KEY);
        return SEC_RESULT_FAILURE;
    }
    AppDirModeGuard guard{ctx.proc(), SEC_OBJECTID_WV_KEY, app_dir,
            static_cast<mode_t>(st.st_mode & 07777)};

    // The raw key is renamed away but the rename cannot be made durable: deleting must fail and put it back.
    if (SecKey_Delete(ctx.proc(), SEC_OBJECTID_WV_KEY) == SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecKey_Delete was supposed to fail when the directory could not be synced");
        return SEC_RESULT_FAILURE;
    }

    if (!rawKeyFileMatches(raw_file, raw_contents) || SecUtils_FileExists(tmp_file) ||
            !rawKeyFileMatches(key_file, key_contents)) {
        SEC_LOG_ERROR("SecKey_Delete did not restore the raw key after the directory sync failed");
        return SEC_RESULT_FAILURE;
    }

    // Replacing the key must fail the same way and leave the previous pair available to TA provisioning.
    if (SecKey_Provision(ctx.proc(), SEC_OBJECTID_WV_KEY, SEC_STORAGELOC_FILE, prov->kc, prov->key.data(),
                prov->key.size()) == SEC_RESULT_SUCCESS ||
            !rawKeyFileMatches(raw_file, raw_contents) || SecUtils_FileExists(tmp_file) ||
            !rawKeyFileMatches(key_file, key_contents)) {
        SEC_LOG_ERROR("Replacing the key did not leave the previous pair in place after the directory sync failed");
        return SEC_RESULT_FAILURE;
    }

    if (chmod(app_dir, guard.mode) != 0) {
        SEC_LOG_ERROR("Could not restore the app_dir mode, errno: %d", errno);
        return SEC_RESULT_FAILURE;
    }
    guard.dir = nullptr;

    if (SecKey_Delete(ctx.proc(), SEC_OBJECTID_WV_KEY) != SEC_RESULT_SUCCESS || SecUtils_FileExists(key_file) ||
            SecUtils_FileExists(raw_file) || SecUtils_FileExists(tmp_file)) {
        SEC_LOG_ERROR("SecKey_Delete did not remove the key once the directory could be synced");
        return SEC_RESULT_FAILURE;
    }

    return SEC_RESULT_SUCCESS;
}
#endif

static Sec_KeyType GroupToKeyType(const EC_GROUP* group) {
    if (nullptr == group)
        return SEC_KEYTYPE_NUM;
    switch (EC_GROUP_get_curve_name(group)) {
        case NID_X9_62_prime256v1:
            return SEC_KEYTYPE_ECC_NISTP256_PUBLIC;
        case 0:
        default:
            return SEC_KEYTYPE_NUM;
    }
}

static Sec_Result Extract_EC_KEY_X_Y(const EC_KEY* ec_key, BIGNUM** xp, BIGNUM** yp, Sec_KeyType* keyTypep) {
    const EC_GROUP* group;
    const EC_POINT* ec_point = nullptr;
    BN_CTX* ctx = nullptr;
    Sec_Result result = SEC_RESULT_FAILURE;

    do {
        if (xp == nullptr) {
            SEC_LOG_ERROR("SecUtils_ExtractEcc_Key_X_Y: X cannot be NULL");
            break;
        }

        group = EC_KEY_get0_group(ec_key);
        if (group == nullptr) {
            SEC_LOG_ERROR("SecUtils_ExtractEcc_Key_X_Y: EC_KEY_get0_group: %s",
                    ERR_error_string(ERR_get_error(), NULL));
            break;
        }

        ec_point = EC_KEY_get0_public_key(ec_key);
        if (ec_point == nullptr) {
            SEC_LOG_ERROR("SecUtils_ExtractEcc_Key_X_Y: EC_KEY_get0_public_key: %s",
                    ERR_error_string(ERR_get_error(), NULL));
            break;
        }

        ctx = BN_CTX_new();
        if (ctx == nullptr) {
            SEC_LOG_ERROR("BN_CTX_new() failed");
            break;
        }

        *xp = BN_new();
        if (*xp == nullptr) {
            SEC_LOG_ERROR("BN_new() failed");
            break;
        }

        if (nullptr != yp) { // if caller wants y coordinate returned
            *yp = BN_new();
            if (*yp == nullptr) {
                SEC_LOG_ERROR("BN_new() failed");
                break;
            }
        }

        if (nullptr != keyTypep) { // if caller wants key type returned
            *keyTypep = GroupToKeyType(group);
        }

        // Get the X coordinate and optionally the Y coordinate
        if (EC_POINT_get_affine_coordinates_GFp(group, ec_point, *xp, yp != nullptr ? *yp : nullptr, ctx) != 1) {
            BN_clear_free(*xp);
            if (nullptr != yp)
                BN_clear_free(*yp);

            SEC_LOG_ERROR("SecUtils_ExtractEcc_Key_X_Y: EC_POINT_get_affine_coordinates_GFp: %s",
                    ERR_error_string(ERR_get_error(), NULL));
            break;
        }

        result = SEC_RESULT_SUCCESS;
    } while (false);

    if (nullptr != ctx)
        BN_CTX_free(ctx);

    return result;
}

static Sec_Result ECCToPubBinary(EC_KEY* ec_key, Sec_ECCRawPublicKey* binary) {
    BIGNUM* x = nullptr;
    BIGNUM* y = nullptr;
    Sec_KeyType keyType;

    if (Extract_EC_KEY_X_Y(ec_key, &x, &y, &keyType) != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("_Extract_EC_KEY_X_Y failed");
        return SEC_RESULT_FAILURE;
    }

    binary->type = keyType;
    Sec_Uint32ToBEBytes(SecKey_GetKeyLenForKeyType(keyType), binary->key_len);
    BigNumToBuffer(x, binary->x, Sec_BEBytesToUint32(binary->key_len));
    BigNumToBuffer(y, binary->y, Sec_BEBytesToUint32(binary->key_len));

    BN_free(y);
    BN_free(x);
    return SEC_RESULT_SUCCESS;
}

Sec_Result testKeyExtractPublicKey(SEC_OBJECTID id, TestKey key, TestKc kc, Sec_StorageLoc loc) {
    TestCtx ctx;
    if (ctx.init() != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    Sec_KeyHandle* keyHandle = ctx.provisionKey(id, loc, key, kc);
    if (keyHandle == nullptr) {
        SEC_LOG_ERROR("ctx.provisionKey failed");
        return SEC_RESULT_FAILURE;
    }

    if (SecKey_IsEcc(TestCreds::getKeyType(key)) == SEC_TRUE) {
        Sec_ECCRawPublicKey public_key;
        memset(&public_key, 0, sizeof(public_key));
        if (SecKey_ExtractECCPublicKey(keyHandle, &public_key) != SEC_RESULT_SUCCESS) {
            SEC_LOG_ERROR("SecKey_ExtractECCPublicKey failed");
            return SEC_RESULT_FAILURE;
        }

        std::vector<SEC_BYTE> secapi(reinterpret_cast<SEC_BYTE*>(&public_key),
                (reinterpret_cast<SEC_BYTE*>(&public_key)) + sizeof(Sec_ECCRawPublicKey));

        TestCtx::printHex("secapi", secapi);

        if (kc != TESTKC_GENERATED) {
            EC_KEY* ec = TestCreds::asOpenSslEcKey(key);
            if (ec == nullptr) {
                SEC_LOG_ERROR("TestCreds::asOpenSslEc failed");
                return SEC_RESULT_FAILURE;
            }

            memset(&public_key, 0, sizeof(public_key));
            ECCToPubBinary(ec, &public_key);
            SEC_ECC_FREE(ec);

            std::vector<SEC_BYTE> openssl(reinterpret_cast<SEC_BYTE*>(&public_key),
                    (reinterpret_cast<SEC_BYTE*>(&public_key)) + sizeof(Sec_ECCRawPublicKey));
            TestCtx::printHex("openssl", openssl);

            if (secapi != openssl) {
                return SEC_RESULT_FAILURE;
            }
        }
    } else {
        Sec_RSARawPublicKey public_key;
        memset(&public_key, 0, sizeof(public_key));
        if (SecKey_ExtractRSAPublicKey(keyHandle, &public_key) != SEC_RESULT_SUCCESS) {
            SEC_LOG_ERROR("SecKey_ExtractRSAPublicKey failed");
            return SEC_RESULT_FAILURE;
        }

        std::vector<SEC_BYTE> secapi(reinterpret_cast<SEC_BYTE*>(&public_key),
                (reinterpret_cast<SEC_BYTE*>(&public_key)) + sizeof(Sec_RSARawPublicKey));

        TestCtx::printHex("secapi", secapi);

        RSA* rsa = TestCreds::asOpenSslRsa(key);
        if (rsa == nullptr) {
            SEC_LOG_ERROR("TestCreds::asOpenSslRsa failed");
            return SEC_RESULT_FAILURE;
        }

        memset(&public_key, 0, sizeof(public_key));
        RSAToPubBinary(rsa, &public_key);
        SEC_RSA_FREE(rsa);

        std::vector<SEC_BYTE> openssl(reinterpret_cast<SEC_BYTE*>(&public_key),
                (reinterpret_cast<SEC_BYTE*>(&public_key)) + sizeof(Sec_RSARawPublicKey));
        TestCtx::printHex("openssl", openssl);

        if (secapi != openssl) {
            return SEC_RESULT_FAILURE;
        }
    }

    return SEC_RESULT_SUCCESS;
}

Sec_Result testKeyGenerate(SEC_OBJECTID id, Sec_KeyType keyType, Sec_StorageLoc loc, bool testEncDec) {
    TestCtx ctx;
    if (ctx.init() != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    if (SecKey_Generate(ctx.proc(), id, keyType, loc) != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecKey_Generate failed");
        return SEC_RESULT_FAILURE;
    }

    if (testEncDec) {
        if (cipherEncDecSingle(&ctx, id, SEC_CIPHERALGORITHM_AES_ECB_NO_PADDING, 256) != SEC_RESULT_SUCCESS) {
            SEC_LOG_ERROR("CipherEncDecSingle failed");
            return SEC_RESULT_FAILURE;
        }
    }

    if (keyType == SEC_KEYTYPE_ECC_NISTP256) {
        Sec_KeyHandle* keyHandle;
        if (SecKey_GetInstance(ctx.proc(), id, &keyHandle) != SEC_RESULT_SUCCESS) {
            SEC_LOG_ERROR("SecKey_GetInstance failed");
            SecKey_Delete(ctx.proc(), id);
            return SEC_RESULT_FAILURE;
        }

        Sec_ECCRawPublicKey public_key;
        if (SecKey_ExtractECCPublicKey(keyHandle, &public_key) != SEC_RESULT_SUCCESS) {
            SEC_LOG_ERROR("SecKey_ExtractECCPublicKey failed");
            SecKey_Release(keyHandle);
            SecKey_Delete(ctx.proc(), id);
            return SEC_RESULT_FAILURE;
        }

        SecKey_Release(keyHandle);
    }

    SecKey_Delete(ctx.proc(), id);

    return SEC_RESULT_SUCCESS;
}

Sec_Result testKeyDeriveHKDF(SEC_OBJECTID id, Sec_KeyType keyType, Sec_StorageLoc loc, Sec_MacAlgorithm macAlgorithm,
        bool testEncDec, bool useSalt) {
    TestCtx ctx;
    if (ctx.init() != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    std::vector<SEC_BYTE> nonce = TestCtx::random(SEC_NONCE_LEN);
    TestCtx::printHex("nonce", nonce);
    std::vector<SEC_BYTE> salt = TestCtx::random(25);
    TestCtx::printHex("salt", salt);
    std::vector<SEC_BYTE> info = TestCtx::random(17);
    TestCtx::printHex("info", info);

    if (SecKey_Derive_HKDF(ctx.proc(), id, keyType, loc, macAlgorithm, nonce.data(), useSalt ? salt.data() : nullptr,
                useSalt ? salt.size() : 0, &info[0], info.size()) != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecKey_Derive_HKDF failed");
        return SEC_RESULT_FAILURE;
    }

    if (testEncDec) {
        if (cipherEncDecSingle(&ctx, id, SEC_CIPHERALGORITHM_AES_ECB_NO_PADDING, 256) != SEC_RESULT_SUCCESS) {
            SEC_LOG_ERROR("CipherEncDecSingle failed");
            return SEC_RESULT_FAILURE;
        }
    }

    SecKey_Delete(ctx.proc(), id);

    return SEC_RESULT_SUCCESS;
}

Sec_Result testKeyDeriveConcatKDF(SEC_OBJECTID id, Sec_KeyType keyType, Sec_StorageLoc loc,
        Sec_DigestAlgorithm digestAlgorithm, bool testEncDec) {
    TestCtx ctx;
    if (ctx.init() != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    std::vector<SEC_BYTE> nonce = TestCtx::random(SEC_NONCE_LEN);
    TestCtx::printHex("nonce", nonce);
    std::vector<SEC_BYTE> otherInfo = TestCtx::random(17);
    TestCtx::printHex("otherInfo", otherInfo);

    if (SecKey_Derive_ConcatKDF(ctx.proc(), id, keyType, loc, digestAlgorithm, &nonce[0], &otherInfo[0],
                otherInfo.size()) != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecKey_Derive_ConcatKDF failed");
        return SEC_RESULT_FAILURE;
    }

    if (testEncDec) {
        if (cipherEncDecSingle(&ctx, id, SEC_CIPHERALGORITHM_AES_ECB_NO_PADDING, 256) != SEC_RESULT_SUCCESS) {
            SEC_LOG_ERROR("CipherEncDecSingle failed");
            return SEC_RESULT_FAILURE;
        }
    }

    SecKey_Delete(ctx.proc(), id);

    return SEC_RESULT_SUCCESS;
}

Sec_Result testKeyDeriveVendorAes128(SEC_OBJECTID id, Sec_KeyType keyType, Sec_StorageLoc loc,
        Sec_MacAlgorithm macAlgorithm, bool testEncDec) {
    TestCtx ctx;
    if (ctx.init() != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    std::vector<SEC_BYTE> input = TestCtx::random(25);
    TestCtx::printHex("input", input);

    if (SecKey_Derive_VendorAes128(ctx.proc(), id, loc, &input[0], input.size()) != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecKey_Derive_VendorAes128 failed");
        return SEC_RESULT_FAILURE;
    }

    if (testEncDec) {
        if (cipherEncDecSingle(&ctx, id, SEC_CIPHERALGORITHM_AES_ECB_NO_PADDING, 256) != SEC_RESULT_SUCCESS) {
            SEC_LOG_ERROR("CipherEncDecSingle failed");
            return SEC_RESULT_FAILURE;
        }
    }

    SecKey_Delete(ctx.proc(), id);

    return SEC_RESULT_SUCCESS;
}

Sec_Result testKeyDeriveKeyLadderAes128(SEC_OBJECTID id, Sec_KeyType keyType, Sec_StorageLoc loc,
        Sec_KeyLadderRoot root, bool testEncDec) {
    TestCtx ctx;
    if (ctx.init() != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    std::vector<std::vector<SEC_BYTE>> inputs;
    inputs.resize(SecProcessor_GetKeyLadderMaxDepth(ctx.proc(), root));

    if (inputs.empty()) {
        SEC_LOG_ERROR("Key ladder not available");
        return SEC_RESULT_FAILURE;
    }

    for (unsigned int i = 0; i < inputs.size(); ++i) {
        inputs[i] = TestCtx::random(SEC_AES_BLOCK_SIZE);

        char buf[8];
        sprintf(buf, "%d", i);

        std::string name;
        name += "input[";
        name += buf;
        name += "]";
        TestCtx::printHex(name.c_str(), inputs[i]);
    }

    size_t inputs_size = inputs.size();
    Sec_Result result = SecKey_Derive_KeyLadderAes128(ctx.proc(), id, loc, root,
            inputs_size > 0 ? &(inputs[0])[0] : nullptr,
            inputs_size > 1 ? &(inputs[1])[0] : nullptr,
            inputs_size > 2 ? &(inputs[2])[0] : nullptr,
            inputs_size > 3 ? &(inputs[3])[0] : nullptr);
    if (result != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecKey_Derive_KeyLadderAes128 failed");
        return SEC_RESULT_FAILURE;
    }

    if (testEncDec) {
        if (cipherEncDecSingle(&ctx, id, SEC_CIPHERALGORITHM_AES_ECB_NO_PADDING, 256) != SEC_RESULT_SUCCESS) {
            SEC_LOG_ERROR("CipherEncDecSingle failed");
            return SEC_RESULT_FAILURE;
        }
    }

    SecKey_Delete(ctx.proc(), id);

    return SEC_RESULT_SUCCESS;
}

Sec_Result testKeyComputeBaseKeyDigest(SEC_OBJECTID id, Sec_DigestAlgorithm alg) {
    TestCtx ctx;
    if (ctx.init() != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    std::vector<SEC_BYTE> nonce = TestCtx::random(SEC_NONCE_LEN);
    TestCtx::printHex("nonce", nonce);

    std::vector<SEC_BYTE> digest;
    digest.resize(SEC_DIGEST_MAX_LEN);
    SEC_SIZE digestLen;

    if (SecKey_ComputeBaseKeyDigest(ctx.proc(), &nonce[0], alg, &digest[0], &digestLen) != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecKey_ComputeBaseKeyDigest failed");
        return SEC_RESULT_FAILURE;
    }

    digest.resize(digestLen);
    TestCtx::printHex("digest", digest);

    return SEC_RESULT_SUCCESS;
}

static EC_KEY* ECCFromDERPriv(const SEC_BYTE* der, SEC_SIZE der_len) {
    const auto* p = der;
    PKCS8_PRIV_KEY_INFO* p8 = nullptr;
    EVP_PKEY* evp_key = nullptr;
    EC_KEY* ecc = nullptr;

    do {
        p8 = d2i_PKCS8_PRIV_KEY_INFO(nullptr, &p, der_len);
        if (p8 != nullptr) {
            evp_key = EVP_PKCS82PKEY(p8);
            if (evp_key == nullptr) {
                SEC_LOG_ERROR("EVP_PKCS82PKEY failed");
                break;
            }
        } else {
            evp_key = d2i_AutoPrivateKey(nullptr, &p, der_len);
            if (evp_key == nullptr) {
                SEC_LOG_ERROR("d2i_AutoPrivateKey failed");
                break;
            }
        }

        ecc = EVP_PKEY_get1_EC_KEY(evp_key);
        if (ecc == nullptr) {
            SEC_LOG_ERROR("EVP_PKEY_get1_EC_KEY failed");
            break;
        }
    } while (false);

    SEC_EVPPKEY_FREE(evp_key);

    if (p8 != nullptr) {
        PKCS8_PRIV_KEY_INFO_free(p8);
    }

    return ecc;
}

static EC_KEY* ECCFromPEMPub(SEC_BYTE* pem, SEC_SIZE pem_len) {
    BIO* bio = nullptr;
    EC_KEY* ec_key = nullptr;

    bio = BIO_new_mem_buf(pem, static_cast<int>(pem_len));
    do {
        ec_key = PEM_read_bio_EC_PUBKEY(bio, &ec_key, Sec_DisablePassphrasePrompt, nullptr);

        if (ec_key == nullptr) {
            SEC_LOG_ERROR("Invalid ECC key container");
            break;
        }
    } while (false);

    SEC_BIO_FREE(bio);

    return ec_key;
}

static EC_KEY* ECCFromDERPub(const SEC_BYTE* der, SEC_SIZE der_len) {
    const auto* p = der;
    EC_KEY* ec_key = nullptr;
    do {
        ec_key = d2i_EC_PUBKEY(&ec_key, &p, der_len);

        if (ec_key == nullptr) {
            SEC_LOG_ERROR("Invalid ECC key container");
            break;
        }
    } while (false);

    return ec_key;
}

static EC_KEY* ECCFromPrivBinary(Sec_ECCRawPrivateKey* binary) {
    BN_CTX* ctx = BN_CTX_new();

    // Note that SEC_KEYTYPE_ECC_NISTP256_PUBLIC is not acceptable,
    // because it won't have a private key value
    if (binary->type != SEC_KEYTYPE_ECC_NISTP256)
        return nullptr;

    EC_KEY* ec_key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1); //create ec_key structure with NIST p256 curve;
    const EC_GROUP* group = EC_KEY_get0_group(ec_key);
    EC_POINT* ec_point;
    do {
        ec_point = EC_POINT_new(group);
        BN_CTX_start(ctx);
        BIGNUM* xp;
        BIGNUM* yp;
        BIGNUM* prvp;
        if (((xp = BN_CTX_get(ctx)) == nullptr) || ((yp = BN_CTX_get(ctx)) == nullptr) ||
                ((prvp = BN_CTX_get(ctx)) == nullptr))
            break;

        EC_POINT_set_affine_coordinates_GFp(group, ec_point,
                BN_bin2bn(binary->x, static_cast<int>(Sec_BEBytesToUint32(binary->key_len)), xp),
                BN_bin2bn(binary->y, static_cast<int>(Sec_BEBytesToUint32(binary->key_len)), yp), ctx);
        EC_KEY_set_public_key(ec_key, ec_point);

        EC_KEY_set_private_key(ec_key,
                BN_bin2bn(binary->prv, static_cast<int>(Sec_BEBytesToUint32(binary->key_len)), prvp));
    } while (false);

    EC_POINT_free(ec_point);
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);

    return ec_key;
}

static EC_KEY* ECCFromPubBinary(Sec_ECCRawPublicKey* binary) {
    BN_CTX* ctx = BN_CTX_new();

    if (binary->type != SEC_KEYTYPE_ECC_NISTP256_PUBLIC && binary->type != SEC_KEYTYPE_ECC_NISTP256)
        return nullptr;

    EC_KEY* ec_key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1); //create ec_key structure with NIST p256 curve;
    const EC_GROUP* group = EC_KEY_get0_group(ec_key);
    EC_POINT* ec_point;
    do {
        ec_point = EC_POINT_new(group);
        BN_CTX_start(ctx);
        BIGNUM* xp;
        BIGNUM* yp;

        if (((xp = BN_CTX_get(ctx)) == nullptr) || ((yp = BN_CTX_get(ctx)) == nullptr))
            break;

        EC_POINT_set_affine_coordinates_GFp(group, ec_point,
                BN_bin2bn(binary->x, static_cast<int>(Sec_BEBytesToUint32(binary->key_len)), xp),
                BN_bin2bn(binary->y, static_cast<int>(Sec_BEBytesToUint32(binary->key_len)), yp), ctx);
        EC_KEY_set_public_key(ec_key, ec_point);
    } while (false);

    EC_POINT_free(ec_point);
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);

    return ec_key;
}

static EC_KEY* ECCFromPEMPriv(SEC_BYTE* pem, SEC_SIZE pem_len) {
    BIO* bio = nullptr;
    EC_KEY* ec_key = nullptr;

    do {
        bio = BIO_new_mem_buf(pem, static_cast<int>(pem_len));
        ec_key = PEM_read_bio_ECPrivateKey(bio, &ec_key, Sec_DisablePassphrasePrompt, nullptr);

        if (ec_key == nullptr) {
            SEC_LOG_ERROR("Invalid ECC key container");
            break;
        }
    } while (false);

    SEC_BIO_FREE(bio);

    return ec_key;
}

static EC_KEY* ECCFromClearKC(Sec_ProcessorHandle* processorHandle, Sec_KeyContainer kc, SEC_BYTE* data,
        SEC_SIZE data_len) {
    EC_KEY* ec_key = nullptr;
    SecUtils_KeyStoreHeader store_header;
    SEC_BYTE store_data[SEC_KEYCONTAINER_MAX_LEN];

    do {
        if (kc == SEC_KEYCONTAINER_DER_ECC_NISTP256) {
            ec_key = ECCFromDERPriv(data, data_len);
            if (ec_key == nullptr) {
                SEC_LOG_ERROR("SecUtils_ECCFromDERPriv failed");
                break;
            }
        } else if (kc == SEC_KEYCONTAINER_DER_ECC_NISTP256_PUBLIC) {
            ec_key = ECCFromDERPub(data, data_len);
            if (ec_key == nullptr) {
                SEC_LOG_ERROR("SecUtils_ECCFromDERPub failed");
                break;
            }
        } else if (kc == SEC_KEYCONTAINER_RAW_ECC_NISTP256) {
            if (data_len == sizeof(Sec_ECCRawPrivateKey)) {
                ec_key = ECCFromPrivBinary(reinterpret_cast<Sec_ECCRawPrivateKey*>(data));
                if (ec_key == nullptr) {
                    SEC_LOG_ERROR("SecUtils_ECCFromPrivBinary failed");
                    break;
                }
            } else {
                SEC_LOG_ERROR("Invalid priv key structure size: %d", data_len);
                break;
            }
        } else if (kc == SEC_KEYCONTAINER_RAW_ECC_NISTP256_PUBLIC) {
            if (data_len != sizeof(Sec_ECCRawPublicKey)) {
                SEC_LOG_ERROR("Invalid pub key structure size: %d", data_len);
                break;
            }

            ec_key = ECCFromPubBinary(reinterpret_cast<Sec_ECCRawPublicKey*>(data));
            if (ec_key == nullptr) {
                SEC_LOG_ERROR("SecUtils_ECCFromPubBinary failed");
                break;
            }
        } else if (kc == SEC_KEYCONTAINER_PEM_ECC_NISTP256) {
            ec_key = ECCFromPEMPriv(data, data_len);
            if (ec_key == nullptr) {
                SEC_LOG_ERROR("SecUtils_ECCFromPEMPriv failed");
                break;
            }
        } else if (kc == SEC_KEYCONTAINER_PEM_ECC_NISTP256_PUBLIC) {
            ec_key = ECCFromPEMPub(data, data_len);
            if (ec_key == nullptr) {
                SEC_LOG_ERROR("SecUtils_ECCFromPEMPub failed");
                break;
            }
        } else if (kc == SEC_KEYCONTAINER_STORE) {
            // Store Key containers are not supported
            Sec_Result result = SecStore_RetrieveData(processorHandle, SEC_FALSE, &store_header, sizeof(store_header),
                    store_data, sizeof(store_data), data, data_len);
            if (result != SEC_RESULT_SUCCESS) {
                SEC_LOG_ERROR("SecStore_RetrieveData failed");
                break;
            }

            ec_key = ECCFromClearKC(processorHandle, static_cast<Sec_KeyContainer>(store_header.inner_kc_type),
                    store_data, SecStore_GetDataLen(data));
            if (ec_key == nullptr) {
                SEC_LOG_ERROR("_ECCFromClearKC failed");
                break;
            }

            SEC_LOG_ERROR("Store key containers are not supported");
            break;
        } else {
            SEC_LOG_ERROR("Unknown container type");
            break;
        }
    } while (false);

    return ec_key;
}

Sec_Result testKeyECDHKeyAgreementWithKDF(SEC_OBJECTID id_derived, SEC_OBJECTID id_priv, TestKey priv, TestKc priv_kc,
        TestKey pub, Sec_KeyType keyType, Sec_StorageLoc loc, Sec_DigestAlgorithm digestAlgorithm, bool testEncDec) {
    TestCtx ctx;
    if (ctx.init() != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    Sec_KeyHandle* keyHandle = nullptr;
    if ((keyHandle = ctx.provisionKey(id_priv, loc, priv, priv_kc)) == nullptr) {
        SEC_LOG_ERROR("ctx.provisionKey failed");
        return SEC_RESULT_FAILURE;
    }

    ProvKey* keyPubRaw = TestCreds::getKey(pub, TESTKC_RAW, SEC_OBJECTID_INVALID);
    EC_KEY* ec_key_pub = ECCFromClearKC(ctx.proc(), keyPubRaw->kc, &(keyPubRaw->key[0]), keyPubRaw->key.size());
    if (ec_key_pub == nullptr) {
        SEC_ECC_FREE(ec_key_pub);
        SEC_LOG_ERROR("_ECCFromClearKC failed");
        delete keyPubRaw;
        return SEC_RESULT_FAILURE;
    }

    delete keyPubRaw;

    Sec_ECCRawPublicKey pub_other;
    if (ECCToPubBinary(ec_key_pub, &pub_other) != SEC_RESULT_SUCCESS) {
        SEC_ECC_FREE(ec_key_pub);
        SEC_LOG_ERROR("_ECCToPubBinary failed");
        return SEC_RESULT_FAILURE;
    }

    SEC_ECC_FREE(ec_key_pub);
    std::vector<SEC_BYTE> other_info = TestCtx::random(52);
    TestCtx::printHex("other_info: ", other_info);

    if (SecKey_ECDHKeyAgreementWithKDF(keyHandle, &pub_other, keyType, id_derived, loc, SEC_KDF_CONCAT,
                digestAlgorithm, &other_info[0], other_info.size()) != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecKey_ECDHKeyAgreementWithKDF failed");
        return SEC_RESULT_FAILURE;
    }

    if (testEncDec) {
        if (cipherEncDecSingle(&ctx, id_derived, SEC_CIPHERALGORITHM_AES_ECB_NO_PADDING, 256) != SEC_RESULT_SUCCESS) {
            SEC_LOG_ERROR("CipherEncDecSingle failed");
            return SEC_RESULT_FAILURE;
        }
    }

    SecKey_Delete(ctx.proc(), id_derived);

    return SEC_RESULT_SUCCESS;
}

Sec_Result testKeyDeriveCMACAES128(SEC_OBJECTID idDerived, SEC_OBJECTID idBase, TestKc baseKc, Sec_KeyType keyType,
        Sec_StorageLoc loc, bool testEncDec, SEC_BYTE counter, uint32_t L) {
    TestCtx ctx;
    if (ctx.init() != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    if (ctx.provisionKey(idBase, loc, TESTKEY_AES128, baseKc) == nullptr) {
        SEC_LOG_ERROR("ctx.provisionKey failed");
        return SEC_RESULT_FAILURE;
    }

    //base key
    TestCtx::printHex("baseKey", TestCreds::asOpenSslAes(TESTKEY_AES128));

    //label
    std::vector<SEC_BYTE> otherData = TestCtx::random(10);
    //separator
    otherData.push_back(0);
    //ctx
    std::vector<SEC_BYTE> ctx2 = TestCtx::random(32);
    otherData.insert(otherData.end(), ctx2.begin(), ctx2.end());

    otherData.push_back(0);
    otherData.push_back(0);
    otherData.push_back(0);
    otherData.push_back(0);
    Sec_Uint32ToBEBytes(L, &otherData[otherData.size() - 4]);

    TestCtx::printHex("otherData", otherData);

    if (SecKey_Derive_CMAC_AES128(ctx.proc(), idDerived, keyType, loc, idBase, &otherData[0], otherData.size(),
                &counter, 1) != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecKey_Derive_CMAC_AES128 failed");
        return SEC_RESULT_FAILURE;
    }

    if (testEncDec) {
        if (SecKey_IsAES(keyType) == SEC_TRUE) {
            if (cipherEncDecSingle(&ctx, idDerived, SEC_CIPHERALGORITHM_AES_ECB_NO_PADDING, 256) !=
                    SEC_RESULT_SUCCESS) {
                SEC_LOG_ERROR("CipherEncDecSingle failed");
                return SEC_RESULT_FAILURE;
            }
        }
    }

    SecKey_Delete(ctx.proc(), idDerived);

    return SEC_RESULT_SUCCESS;
}

Sec_Result testKeyDeriveBaseKey(SEC_OBJECTID idDerived, Sec_StorageLoc loc) {
    TestCtx ctx;
    if (ctx.init() != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    std::vector<SEC_BYTE> nonce = TestCtx::random(SEC_NONCE_LEN);
    TestCtx::printHex("nonce", nonce);

    if (SecKey_Derive_BaseKey(ctx.proc(), idDerived, SEC_KEYTYPE_HMAC_128, loc, &nonce[0]) != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecKey_Derive_BaseKey failed");
        return SEC_RESULT_FAILURE;
    }

    SecKey_Delete(ctx.proc(), idDerived);

    return SEC_RESULT_SUCCESS;
}

Sec_Result testKeyDeriveHKDFBaseKey(Sec_KeyType typeDerived, Sec_StorageLoc loc, Sec_MacAlgorithm macAlgorithm) {
    Sec_Result result = SEC_RESULT_FAILURE;
    SEC_OBJECTID baseKeyId = SEC_OBJECTID_USER_BASE;
    SEC_OBJECTID idDerived = baseKeyId + 1;
    SEC_OBJECTID idDerivedSecond = idDerived + 1;

    TestCtx ctx;
    if (ctx.init() != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    std::vector<SEC_BYTE> nonce = TestCtx::random(SEC_NONCE_LEN);
    TestCtx::printHex("nonce", nonce);

    std::vector<SEC_BYTE> salt = TestCtx::random(20);
    TestCtx::printHex("salt", salt);

    std::vector<SEC_BYTE> info = TestCtx::random(40);
    TestCtx::printHex("info", info);
    do {
        if (SecKey_Derive_BaseKey(ctx.proc(), baseKeyId, SEC_KEYTYPE_HMAC_128, loc, &nonce[0]) != SEC_RESULT_SUCCESS) {
            SEC_LOG_ERROR("SecKey_Derive_BaseKey failed");
            break;
        }

        if (SecKey_Derive_HKDF_BaseKey(ctx.proc(), idDerived, typeDerived, loc, macAlgorithm, &salt[0], salt.size(),
                    &info[0], info.size(), baseKeyId) != SEC_RESULT_SUCCESS) {
            SEC_LOG_ERROR("SecKey_Derive_HKDF_BaseKey failed");
            break;
        }

        //repeat derivation
        if (SecKey_Derive_BaseKey(ctx.proc(), baseKeyId, SEC_KEYTYPE_HMAC_128, loc, &nonce[0]) != SEC_RESULT_SUCCESS) {
            SEC_LOG_ERROR("SecKey_Derive_BaseKey failed");
            break;
        }

        if (SecKey_Derive_HKDF_BaseKey(ctx.proc(), idDerivedSecond, typeDerived, loc, macAlgorithm, &salt[0],
                    salt.size(), &info[0], info.size(), baseKeyId) != SEC_RESULT_SUCCESS) {
            SEC_LOG_ERROR("SecKey_Derive_HKDF_BaseKey failed");
            break;
        }

        //test enc/dec or mac
        if (SecKey_IsAES(typeDerived) == SEC_TRUE) {
            if (aesKeyCheck(ctx.proc(), idDerived, idDerivedSecond) != SEC_RESULT_SUCCESS) {
                SEC_LOG_ERROR("AesKeyCheck failed");
                break;
            }
        } else {
            if (macCheck(ctx.proc(), SEC_MACALGORITHM_HMAC_SHA256, idDerived, idDerivedSecond) != SEC_RESULT_SUCCESS) {
                SEC_LOG_ERROR("MacCheck failed");
                break;
            }
        }

        result = SEC_RESULT_SUCCESS;
    } while (false);

    SecKey_Delete(ctx.proc(), baseKeyId);
    SecKey_Delete(ctx.proc(), idDerived);
    SecKey_Delete(ctx.proc(), idDerivedSecond);

    return result;
}

Sec_Result testKeyDeriveConcatKDFBaseKey(Sec_KeyType typeDerived, Sec_StorageLoc loc,
        Sec_DigestAlgorithm digestAlgorithm) {
    SEC_OBJECTID baseKeyId = SEC_OBJECTID_USER_BASE;
    SEC_OBJECTID idDerived = baseKeyId + 1;
    SEC_OBJECTID idDerivedSecond = idDerived + 1;
    Sec_Result result = SEC_RESULT_FAILURE;

    TestCtx ctx;
    if (ctx.init() != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    std::vector<SEC_BYTE> nonce = TestCtx::random(SEC_NONCE_LEN);
    TestCtx::printHex("nonce", nonce);

    std::vector<SEC_BYTE> info = TestCtx::random(40);
    TestCtx::printHex("info", info);
    do {
        if (SecKey_Derive_BaseKey(ctx.proc(), baseKeyId, SEC_KEYTYPE_AES_128, loc, &nonce[0]) != SEC_RESULT_SUCCESS) {
            SEC_LOG_ERROR("SecKey_Derive_BaseKey failed");
            break;
        }

        if (SecKey_Derive_ConcatKDF_BaseKey(ctx.proc(), idDerived, typeDerived, loc, digestAlgorithm, &info[0],
                    info.size(), baseKeyId) != SEC_RESULT_SUCCESS) {
            SEC_LOG_ERROR("SecKey_Derive_ConcatKDF_BaseKey failed");
            SecKey_Delete(ctx.proc(), baseKeyId);
            break;
        }

        //repeat derivation
        if (SecKey_Derive_BaseKey(ctx.proc(), baseKeyId, SEC_KEYTYPE_AES_128, loc, &nonce[0]) != SEC_RESULT_SUCCESS) {
            SEC_LOG_ERROR("SecKey_Derive_BaseKey failed");
            break;
        }

        if (SecKey_Derive_ConcatKDF_BaseKey(ctx.proc(), idDerivedSecond, typeDerived, loc, digestAlgorithm, &info[0],
                    info.size(), baseKeyId) != SEC_RESULT_SUCCESS) {
            SEC_LOG_ERROR("SecKey_Derive_ConcatKDF_BaseKey failed");
            SecKey_Delete(ctx.proc(), baseKeyId);
            break;
        }

        //test enc/dec or mac
        if (SecKey_IsAES(typeDerived) == SEC_TRUE) {
            if (aesKeyCheck(ctx.proc(), idDerived, idDerivedSecond) != SEC_RESULT_SUCCESS) {
                SEC_LOG_ERROR("AesKeyCheck failed");
                break;
            }
        } else {
            if (macCheck(ctx.proc(), SEC_MACALGORITHM_HMAC_SHA256, idDerived, idDerivedSecond) != SEC_RESULT_SUCCESS) {
                SEC_LOG_ERROR("MacCheck failed");
                break;
            }
        }

        result = SEC_RESULT_SUCCESS;
    } while (false);

    SecKey_Delete(ctx.proc(), baseKeyId);
    SecKey_Delete(ctx.proc(), idDerived);
    SecKey_Delete(ctx.proc(), idDerivedSecond);

    return result;
}

Sec_Result testExportProvisionedKey(TestKey key, TestKc kc) {
    TestCtx ctx;
    if (ctx.init() != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("TestCtx.init failed");
        return SEC_RESULT_FAILURE;
    }

    //provision encryption key
    Sec_KeyHandle* keyHandle = ctx.provisionKey(SEC_OBJECTID_USER_BASE, SEC_STORAGELOC_RAM, key, kc);
    if (keyHandle == nullptr) {
        SEC_LOG_ERROR("ProvisionKey failed");
        return SEC_RESULT_FAILURE;
    }

    //export j-type key
    std::vector<SEC_BYTE> derivation_input = TestCtx::random(SEC_AES_BLOCK_SIZE);
    std::vector<SEC_BYTE> exported_key;
    exported_key.resize(SEC_KEYCONTAINER_MAX_LEN);
    SEC_SIZE exported_len;

    if (SecKey_ExportKey(keyHandle, &derivation_input[0], &exported_key[0], exported_key.size(), &exported_len) !=
            SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecKey_ExportKey failed");
        return SEC_RESULT_FAILURE;
    }
    exported_key.resize(exported_len);

    //provision exported
    if (SecKey_Provision(ctx.proc(), SEC_OBJECTID_USER_BASE, SEC_STORAGELOC_RAM, SEC_KEYCONTAINER_EXPORTED,
                &exported_key[0], exported_key.size()) != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecKey_Provision failed");
        return SEC_RESULT_FAILURE;
    }

    Sec_KeyHandle* exportedKeyHandle;
    if (SecKey_GetInstance(ctx.proc(), SEC_OBJECTID_USER_BASE, &exportedKeyHandle) != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecKey_GetInstance failed");
        return SEC_RESULT_FAILURE;
    }

    //grab properties from exported
    Sec_KeyProperties exported_props;
    if (SecKey_GetProperties(exportedKeyHandle, &exported_props) != SEC_RESULT_SUCCESS) {
        SEC_LOG_ERROR("SecKey_GetProperties failed");
        return SEC_RESULT_FAILURE;
    }

    SecKey_Release(exportedKeyHandle);
    return SEC_RESULT_SUCCESS;
}
