import OpenSSL

// OpenSSL 3 turned these into C macros, which Swift can't import.
// These wrappers keep the original names used throughout the reader.

@inline(__always)
func sk_X509_num(_ stack: OpaquePointer?) -> Int32 {
  OPENSSL_sk_num(stack)
}

@inline(__always)
func sk_X509_value(_ stack: OpaquePointer?, _ index: Int32) -> OpaquePointer? {
  OpaquePointer(OPENSSL_sk_value(stack, index))
}

@inline(__always)
func EVP_PKEY_base_id(_ key: OpaquePointer?) -> Int32 {
  EVP_PKEY_get_base_id(key)
}
