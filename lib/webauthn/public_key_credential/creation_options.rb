# frozen_string_literal: true

require "cose/algorithm"
require "webauthn/public_key_credential/options"
require "webauthn/public_key_credential/rp_entity"
require "webauthn/public_key_credential/user_entity"

module WebAuthn
  class PublicKeyCredential
    class CreationOptions < Options
      RESIDENT_KEY_KEYS = [:resident_key, :residentKey, "resident_key", "residentKey"].freeze
      REQUIRE_RESIDENT_KEY_KEYS = [
        :require_resident_key, :requireResidentKey, "require_resident_key", "requireResidentKey"
      ].freeze
      private_constant :RESIDENT_KEY_KEYS, :REQUIRE_RESIDENT_KEY_KEYS

      attr_accessor(
        :attestation,
        :attestation_formats,
        :exclude,
        :algs,
        :rp,
        :user
      )
      attr_writer :authenticator_selection

      def initialize(
        attestation: nil,
        attestation_formats: nil,
        authenticator_selection: nil,
        exclude_credentials: nil,
        exclude: nil,
        pub_key_cred_params: nil,
        algs: nil,
        rp: {},
        user:,
        **keyword_arguments
      )
        super(**keyword_arguments)

        @attestation = attestation
        @attestation_formats = attestation_formats
        @authenticator_selection = authenticator_selection
        @exclude_credentials = exclude_credentials
        @exclude = exclude
        @pub_key_cred_params = pub_key_cred_params
        @algs = algs

        @rp =
          if rp.is_a?(Hash)
            rp = rp.dup
            rp[:name] ||= relying_party.name
            rp[:id] ||= relying_party.id

            RPEntity.new(**rp)
          else
            rp
          end

        @user =
          if user.is_a?(Hash)
            UserEntity.new(**user)
          else
            user
          end
      end

      def exclude_credentials
        @exclude_credentials || exclude_credentials_from_exclude
      end

      def pub_key_cred_params
        @pub_key_cred_params || pub_key_cred_params_from_algs
      end

      def authenticator_selection
        selection = @authenticator_selection

        if selection.is_a?(Hash) && resident_key_required?(selection) && !require_resident_key_given?(selection)
          selection.merge(require_resident_key: true)
        else
          selection
        end
      end

      private

      def attributes
        super.concat(
          [:rp, :user, :pub_key_cred_params, :attestation, :attestation_formats, :authenticator_selection,
           :exclude_credentials]
        )
      end

      def resident_key_required?(selection)
        RESIDENT_KEY_KEYS.any? { |key| selection[key].to_s == "required" }
      end

      def require_resident_key_given?(selection)
        REQUIRE_RESIDENT_KEY_KEYS.any? { |key| selection.key?(key) }
      end

      def exclude_credentials_from_exclude
        if exclude
          as_public_key_descriptors(exclude)
        end
      end

      def pub_key_cred_params_from_algs
        Array(algs || relying_party.algorithms).map do |alg|
          alg_id =
            if alg.is_a?(String) || alg.is_a?(Symbol)
              COSE::Algorithm.by_name(alg.to_s).id
            else
              alg
            end

          { type: TYPE_PUBLIC_KEY, alg: alg_id }
        end
      end
    end
  end
end
