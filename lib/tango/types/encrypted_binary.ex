defmodule Tango.Types.EncryptedBinary do
  @moduledoc """
  Ecto type that stores binary data encrypted with `Tango.Vault`'s keys.

  It is an `Ecto.Encrypted` type: each value is encrypted with AES-256-GCM under a key
  derived for that value, and decrypted again when loaded. Used for OAuth tokens and
  client secrets.
  """

  use Ecto.Encrypted

  @impl Ecto.Encrypted
  defdelegate keys, to: Tango.Vault

  # A `Tango.RedactedParams.Secret` stands in for a credential while it is written, so
  # query metadata never holds it. It is resolved here, in the writing process.
  @impl Ecto.Encrypted
  def encode(%Tango.RedactedParams.Secret{} = secret), do: Tango.RedactedParams.fetch(secret)
  def encode(plaintext) when is_binary(plaintext), do: {:ok, plaintext}
  def encode(_value), do: :error
end
