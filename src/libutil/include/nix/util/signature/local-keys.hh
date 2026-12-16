#pragma once
///@file

#include "nix/util/json-impls.hh"

#include <string>
#include <string_view>

namespace nix {

/**
 * A cryptographic signature, without saying which key produced
 * it.
 */
struct Signature
{
    /**
     * The raw signature bytes.
     */
    std::string sig;

    /**
     * @param sig the raw bytes of an Ed25519 signature. Not checked:
     * a malformed signature just fails to verify.
     */
    static Signature fromEd25519(std::string sig)
    {
        return Signature(std::move(sig));
    }

    auto operator<=>(const Signature &) const = default;

private:

    explicit Signature(std::string sig)
        : sig(std::move(sig))
    {
    }
};

struct PublicKey;

struct SecretKey
{
    /**
     * The raw secret key bytes: the 32-byte seed followed by the
     * 32-byte public key.
     */
    std::string key;

    /**
     * @param key the raw secret key bytes.
     */
    static SecretKey fromRaw(std::string key);

    /**
     * Return a detached signature of the given string.
     */
    Signature signDetached(std::string_view s) const;

    PublicKey toPublicKey() const;

    static SecretKey generate();

private:

    explicit SecretKey(std::string key)
        : key(std::move(key))
    {
    }
};

struct PublicKey
{
    /**
     * The raw public key bytes.
     */
    std::string key;

    /**
     * @param key the raw public key bytes.
     */
    static PublicKey fromRaw(std::string key);

    /**
     * @return true iff `sig` is a correct signature over `data` using
     * this key.
     */
    bool verifyDetached(std::string_view data, const Signature & sig) const;

private:

    explicit PublicKey(std::string key)
        : key(std::move(key))
    {
    }
};

} // namespace nix

JSON_IMPL(nix::Signature)
