# frozen_string_literal: true

require "spec_helper"

RSpec.describe WebAuthn::AuthenticatorData::AttestedCredentialData do
  let(:cose_key_data) { fake_cose_credential_key }

  def raw_attested_credential_data(options = {})
    options = {
      aaguid: SecureRandom.random_bytes(16),
      id: SecureRandom.random_bytes(16),
      public_key: cose_key_data
    }.merge(options)

    options[:aaguid] + [options[:id].length].pack("n*") + options[:id] + options[:public_key]
  end

  describe "#valid?" do
    it "returns false if public key is missing" do
      raw_data = raw_attested_credential_data(public_key: CBOR.encode(""))

      attested_credential_data =
        WebAuthn::AuthenticatorData::AttestedCredentialData.deserialize(raw_data)

      expect(attested_credential_data.valid?).to be_falsy
      expect(attested_credential_data.credential).to eq(nil)
    end

    {
      "is empty" => "",
      "is truncated" => CBOR.encode(1 => 2, 3 => -7)[0..-2],
      "is not a map" => CBOR.encode(nil),
      "has an unknown key type" => CBOR.encode(1 => 99, 3 => -7),
      "misses the curve" => CBOR.encode(1 => 2, 3 => -7, -2 => "x", -3 => "y")
    }.each do |description, public_key|
      it "returns false if public key #{description}" do
        raw_data = raw_attested_credential_data(public_key: public_key)

        attested_credential_data =
          WebAuthn::AuthenticatorData::AttestedCredentialData.deserialize(raw_data)

        expect(attested_credential_data.valid?).to be_falsy
        expect(attested_credential_data.credential).to eq(nil)
      end
    end

    it "returns false if public key doesn't contain the alg parameter" do
      raw_data = raw_attested_credential_data(public_key: fake_cose_credential_key(algorithm: nil))

      attested_credential_data =
        WebAuthn::AuthenticatorData::AttestedCredentialData.deserialize(raw_data)

      expect(attested_credential_data.valid?).to be_falsy
      expect(attested_credential_data.credential).to eq(nil)
    end

    it "returns true if all data is present" do
      raw_data = raw_attested_credential_data(id: "this-is-a-credential-id")
      attested_credential_data = WebAuthn::AuthenticatorData::AttestedCredentialData.deserialize(raw_data)

      expect(attested_credential_data.valid?).to be_truthy
      expect(attested_credential_data.credential.id).to eq("this-is-a-credential-id")
      expect(attested_credential_data.credential.public_key).to eq(cose_key_data)
    end
  end
end
