# frozen_string_literal: true

require "spec_helper"

RSpec.describe WebAuthn::FakeAuthenticator do
  describe "#make_credential" do
    it "includes the given sign count in the authenticator data" do
      attestation_object = described_class.new.make_credential(
        rp_id: "localhost",
        client_data_hash: OpenSSL::Digest.digest("SHA256", "client data"),
        sign_count: 5
      )

      authenticator_data = WebAuthn::AuthenticatorData.deserialize(CBOR.decode(attestation_object)["authData"])

      expect(authenticator_data.sign_count).to eq(5)
    end
  end
end
