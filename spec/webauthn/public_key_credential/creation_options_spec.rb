# frozen_string_literal: true

require "spec_helper"
require "webauthn/public_key_credential/creation_options"

RSpec.describe WebAuthn::PublicKeyCredential::CreationOptions do
  let(:user_id) { WebAuthn.generate_user_id }
  let(:creation_options) do
    WebAuthn::PublicKeyCredential::CreationOptions.new(
      user: { id: user_id, name: "User", display_name: "User Display" }
    )
  end

  it "has a challenge" do
    expect(creation_options.challenge.class).to eq(String)
    expect(creation_options.challenge.encoding).to eq(Encoding::ASCII)
    expect(creation_options.challenge.length).to be >= 32
  end

  context "public key params" do
    it "has default public key params" do
      params = creation_options.pub_key_cred_params

      array = [
        { type: "public-key", alg: -7 },
        { type: "public-key", alg: -37 },
        { type: "public-key", alg: -257 },
      ]

      expect(params).to match_array(array)
    end

    context "when extra alg added" do
      before do
        WebAuthn.configuration.algorithms << "RS1"
      end

      it "is added to public key params" do
        params = creation_options.pub_key_cred_params

        array = [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -37 },
          { type: "public-key", alg: -257 },
          { type: "public-key", alg: -65535 },
        ]

        expect(params).to match_array(array)
      end
    end
  end

  context "Relying Party info" do
    it "has relying party name default to nothing" do
      expect(creation_options.rp.name).to eq(nil)
    end

    context "when configured" do
      before do
        WebAuthn.configuration.rp_name = "Example Inc."
        WebAuthn.configuration.rp_id = "example.com"
      end

      it "has the configured values" do
        expect(creation_options.rp.name).to eq("Example Inc.")
        expect(creation_options.rp.id).to eq("example.com")
      end
    end
  end

  it "has user info" do
    expect(creation_options.user.id).to eq(user_id)
    expect(creation_options.user.name).to eq("User")
    expect(creation_options.user.display_name).to eq("User Display")
  end

  context "client timeout" do
    it "has a default client timeout" do
      expect(creation_options.timeout).to(eq(300000))
    end

    context "when client timeout is configured" do
      before do
        WebAuthn.configuration.credential_options_timeout = 60000
      end

      it "updates the client timeout" do
        expect(creation_options.timeout).to(eq(60000))
      end
    end
  end

  it "has everything" do
    options = WebAuthn::PublicKeyCredential::CreationOptions.new(
      rp: {
        id: "rp-id",
        name: "rp-name"
      },
      user: {
        id: "user-id",
        name: "user-name",
        display_name: "user-display-name"
      },
      pub_key_cred_params: [{ type: "public-key", alg: -7 }],
      timeout: 10_000,
      exclude_credentials: [{ type: "public-key", id: "credential-id", transports: ["usb", "nfc"] }],
      authenticator_selection: {
        authenticator_attachment: "cross-platform",
        resident_key: "required",
        user_verification: "required"
      },
      attestation: "direct",
      attestation_formats: ["packed", "tpm"],
      hints: ["security-key", "hybrid"],
      extensions: { whatever: "whatever" },
    )

    hash = options.as_json

    expect(hash[:rp]).to eq(id: "rp-id", name: "rp-name")
    expect(hash[:user]).to eq(
      id: "user-id", name: "user-name", displayName: "user-display-name"
    )
    expect(hash[:pubKeyCredParams]).to eq([{ type: "public-key", alg: -7 }])
    expect(hash[:timeout]).to eq(10_000)
    expect(hash[:excludeCredentials]).to eq([{ type: "public-key", id: "credential-id", transports: ["usb", "nfc"] }])
    expect(hash[:authenticatorSelection]).to eq(
      authenticatorAttachment: "cross-platform",
      residentKey: "required",
      userVerification: "required",
      requireResidentKey: true
    )
    expect(hash[:attestation]).to eq("direct")
    expect(hash[:attestationFormats]).to eq(["packed", "tpm"])
    expect(hash[:hints]).to eq(["security-key", "hybrid"])
    expect(hash[:extensions]).to eq(whatever: "whatever")
    expect(hash[:challenge]).to be_truthy
  end

  context "authenticator selection" do
    def creation_options(authenticator_selection)
      WebAuthn::PublicKeyCredential::CreationOptions.new(
        user: { id: "user-id", name: "user-name" },
        authenticator_selection: authenticator_selection
      )
    end

    it "adds requireResidentKey when residentKey is required" do
      hash = creation_options(resident_key: "required").as_json

      expect(hash[:authenticatorSelection]).to eq(residentKey: "required", requireResidentKey: true)
    end

    it "adds requireResidentKey when residentKey is given as a camelCase string key" do
      hash = creation_options("residentKey" => "required").as_json

      expect(hash[:authenticatorSelection]).to eq(residentKey: "required", requireResidentKey: true)
    end

    it "keeps an explicit requireResidentKey value" do
      hash = creation_options(resident_key: "required", require_resident_key: false).as_json

      expect(hash[:authenticatorSelection]).to eq(residentKey: "required", requireResidentKey: false)
    end

    it "does not add requireResidentKey when residentKey is preferred or discouraged" do
      ["preferred", "discouraged"].each do |value|
        hash = creation_options(resident_key: value).as_json

        expect(hash[:authenticatorSelection]).to eq(residentKey: value)
      end
    end

    it "does not mutate the given authenticator selection" do
      selection = { resident_key: "required" }

      creation_options(selection).as_json

      expect(selection).to eq(resident_key: "required")
    end
  end

  it "has minimum required" do
    options = WebAuthn::PublicKeyCredential::CreationOptions.new(
      user: {
        id: "user-id",
        name: "user-name",
      }
    )

    hash = options.as_json

    expect(hash[:rp]).to eq({})
    expect(hash[:user]).to eq(
      id: "user-id", name: "user-name", displayName: 'user-name'
    )
    expect(hash[:pubKeyCredParams]).to eq(
      [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -37 }, { type: "public-key", alg: -257 }]
    )
    expect(hash[:timeout]).to eq(300_000)
    expect(hash[:challenge]).to be_truthy
    expect(hash[:extensions]).to eq({})
    expect(hash).not_to have_key(:excludeCredentials)
    expect(hash).not_to have_key(:authenticatorSelection)
    expect(hash).not_to have_key(:attestation)
    expect(hash).not_to have_key(:attestationFormats)
    expect(hash).not_to have_key(:hints)
  end

  it "accepts shorthand for exclude_credentials" do
    options = WebAuthn::PublicKeyCredential::CreationOptions.new(user: { id: "id", name: "name" }, exclude: "id")

    expect(options.exclude).to eq("id")
    expect(options.exclude_credentials).to eq([{ type: "public-key", id: "id" }])
    expect(options.as_json[:excludeCredentials]).to eq([{ type: "public-key", id: "id" }])
  end

  it "accepts alg name for pub_key_cred_params" do
    options = WebAuthn::PublicKeyCredential::CreationOptions.new(user: { id: "id", name: "name" }, algs: "RS256")

    expect(options.algs).to eq("RS256")
    expect(options.pub_key_cred_params).to eq([{ type: "public-key", alg: -257 }])
    expect(options.as_json[:pubKeyCredParams]).to eq([{ type: "public-key", alg: -257 }])
  end

  it "accepts alg id for pub_key_cred_params" do
    options = WebAuthn::PublicKeyCredential::CreationOptions.new(user: { id: "id", name: "name" }, algs: -257)

    expect(options.algs).to eq(-257)
    expect(options.pub_key_cred_params).to eq([{ type: "public-key", alg: -257 }])
    expect(options.as_json[:pubKeyCredParams]).to eq([{ type: "public-key", alg: -257 }])
  end
end
