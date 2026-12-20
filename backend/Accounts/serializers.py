
from django.contrib.auth.password_validation import validate_password
from django.contrib.auth import get_user_model
from django.db.models import Q

from rest_framework import serializers


User = get_user_model()


class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = [
            "id",
            "username",
            "first_name",
            "email",
            "status",
            "email_verified",
            "date_joined",
        ]
        read_only_fields = fields


class RegisterSerializer(serializers.ModelSerializer):
    password = serializers.CharField(
        write_only = True,
        trim_whitespace = False,
    )

    password_confirm = serializers.CharField(
        write_only = True,
        trim_whitespace = False,
    )

    class Meta:
        model = User
        fields = [
            "username",
            "first_name",
            "email",
            "password",
            "password_confirm",
        ]

    def validate_username(self, value):
        value = value.strip()

        if not value:
            raise serializers.ValidationError(
                "Username is required."
            )

        if User.objects.filter(username__iexact = value).exists():
            raise serializers.ValidationError(
                "This username is already taken."
            )

        return value

    def validate_email(self, value):
        value = value.strip().lower()

        if User.objects.filter(email__iexact = value).exists():
            raise serializers.ValidationError(
                "An account with this email already exists."
            )

        return value

    def validate(self, attrs):
        password = attrs.get("password")
        password_confirm = attrs.get("password_confirm")

        if password != password_confirm:
            raise serializers.ValidationError({
                "password_confirm": "Passwords do not match."
            })

        validate_password(password)

        return attrs

    def create(self, validated_data):
        validated_data.pop("password_confirm")

        password = validated_data.pop("password")

        return User.objects.create_user(
            password = password,
            **validated_data,
        )


class LoginSerializer(serializers.Serializer):
    identifier = serializers.CharField(
        trim_whitespace = True,
    )

    password = serializers.CharField(
        write_only = True,
        trim_whitespace = False,
    )

    def validate(self, attrs):
        identifier = attrs["identifier"].strip()
        password = attrs["password"]

        matching_users = list(
            User.objects.filter(
                Q(username__iexact = identifier)
 | Q(email__iexact = identifier)
        )[: 2]
        )

        if len(matching_users) != 1:
            raise serializers.ValidationError({
                "detail": "Invalid username/email or password."
            })

        user = matching_users[0]

        if not user.check_password(password):
            raise serializers.ValidationError({
                "detail": "Invalid username/email or password."
            })

        if not user.is_active:
            raise serializers.ValidationError({
                "detail": (
                    "Your account is not active. "
                    "Verify your email or contact support."
                )
            })

        attrs["user"] = user

        return attrs


class EmailVerificationSerializer(serializers.Serializer):
        token = serializers.CharField(
            trim_whitespace = True,
        )


class PasswordChangeSerializer(serializers.Serializer):
        current_password = serializers.CharField(
            write_only = True,
            trim_whitespace = False,
        )

        new_password = serializers.CharField(
            write_only = True,
            trim_whitespace = False,
        )

        new_password_confirm = serializers.CharField(
            write_only = True,
            trim_whitespace = False,
        )

        def validate_current_password(self, value):
            user = self.context["request"].user

            if not user.check_password(value):
                raise serializers.ValidationError(
                    "Current password is incorrect."
                )

            return value

        def validate(self, attrs):
            if attrs["new_password"] != attrs["new_password_confirm"]:
                raise serializers.ValidationError({
                    "new_password_confirm": "Passwords do not match."
                })

            validate_password(
                attrs["new_password"],
                user = self.context["request"].user,
            )

            if attrs["current_password"] == attrs["new_password"]:
                raise serializers.ValidationError({
                    "new_password": (
                        "New password must be different "
                        "from the current password."
                    )
                })

            return attrs

class ProfileUpdateSerializer(serializers.ModelSerializer):
        class Meta:
            model = User
            fields = ["username", "first_name"]

        def validate_username(self, value):
            value = value.strip()

            if User.objects.filter(
                username__iexact = value
            ).exclude(pk = self.instance.pk).exists():
                raise serializers.ValidationError(
                    "This username is already taken."
                )

            return value

class ResendVerificationSerializer(serializers.Serializer):
        email = serializers.EmailField()

        def validate_email(self, value):
            return value.strip().lower()


class GoogleAuthSerializer(serializers.Serializer):
        id_token = serializers.CharField(
            write_only = True,
            trim_whitespace = True,
        )

class PasswordEmailChangeSerializer(serializers.Serializer):

        current_password = serializers.CharField(
            write_only = True,
            trim_whitespace = False,
        )

        new_email = serializers.EmailField()

        def validate_current_password(self, value):
            user = self.context["request"].user

            if not user.check_password(value):
                raise serializers.ValidationError(
                    "Current password is incorrect."
                )

            return value

        def validate_new_email(self, value):
            value = value.strip().lower()
            user = self.context["request"].user

            if value == user.email.lower():
                raise serializers.ValidationError(
                    "This is already your current email address."
                )

            if User.objects.filter(email__iexact = value).exclude(
                pk = user.pk
            ).exists():
                raise serializers.ValidationError(
                    "An account with this email already exists."
                )

            return value


class GoogleEmailChangeSerializer(serializers.Serializer):

        old_id_token = serializers.CharField(
            write_only = True,
            trim_whitespace = True,
        )

        new_id_token = serializers.CharField(
            write_only = True,
            trim_whitespace = True,
        )

        preserve_first_name = serializers.BooleanField(
            default = True,
        )


class ConfirmEmailChangeSerializer(serializers.Serializer):

        token = serializers.CharField(
            trim_whitespace = True,
        )


class PasswordResetRequestSerializer(serializers.Serializer):
    email = serializers.EmailField()

    def validate_email(self, value):
        return value.strip().lower()


class PasswordResetConfirmSerializer(serializers.Serializer):
    uid = serializers.CharField(trim_whitespace = True)
    token = serializers.CharField(trim_whitespace = True)
    new_password = serializers.CharField(write_only = True, trim_whitespace = False)
    new_password_confirm = serializers.CharField(write_only = True, trim_whitespace = False)

    def validate(self, attrs):
        if attrs["new_password"] != attrs["new_password_confirm"]:
            raise serializers.ValidationError({
                "new_password_confirm": "Passwords do not match."
            })
        validate_password(attrs["new_password"])
        return attrs
