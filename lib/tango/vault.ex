defmodule Tango.Vault do
  @moduledoc """
  Encrypts OAuth tokens and client secrets for storage.

  It uses `Ecto.Encrypted`: AES-256-GCM through Erlang's `:crypto`, with a key derived
  for each value from the configured `:encryption_key` and a random salt, and the key's
  tag stored in front of every value. It needs no process.
  """

  @key_tag "v1"

  @doc "The keys values are encrypted and decrypted with. The first one encrypts."
  def keys, do: [%{tag: @key_tag, cipher: :aes_256_gcm, key: get_encryption_key()}]

  @doc """
  Encrypts data with the first key.

  ## Examples

      encrypted = Tango.Vault.encrypt("sensitive_token")
      decrypted = Tango.Vault.decrypt(encrypted)
  """
  def encrypt(plaintext) when is_binary(plaintext), do: Ecto.Encrypted.encrypt(keys(), plaintext)

  @doc """
  Decrypts data with the key whose tag it carries.

  Returns `{:ok, plaintext}` or `{:error, reason}`.
  """
  def decrypt(ciphertext) when is_binary(ciphertext) do
    case Ecto.Encrypted.decrypt(keys(), ciphertext) do
      {:ok, plaintext} -> {:ok, plaintext}
      :error -> {:error, "not encrypted with a key Tango.Vault has, or altered since"}
    end
  end

  @doc """
  Gets the encryption key from application configuration.

  Accepts 32 raw bytes or their base64 encoding. Read each time a key is needed.
  """
  def get_encryption_key do
    key = Application.get_env(:tango, :encryption_key)

    case key do
      nil ->
        raise ArgumentError, "Tango encryption key not configured. Set :encryption_key in config."

      key when byte_size(key) == 32 ->
        key

      key ->
        case Base.decode64(key) do
          {:ok, decoded} when byte_size(decoded) == 32 ->
            decoded

          {:ok, decoded} ->
            raise ArgumentError,
                  "Decoded key must be 32 bytes, got #{byte_size(decoded)} bytes"

          :error ->
            raise ArgumentError,
                  "Key must be 32 bytes or valid base64-encoded 32 bytes, got #{byte_size(key)} bytes"
        end
    end
  end
end
