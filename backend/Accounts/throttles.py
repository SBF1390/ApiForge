from rest_framework.exceptions import ImproperlyConfigured
from rest_framework.throttling import ScopedRateThrottle


class AuthRateThrottle(ScopedRateThrottle):
    """
    IP-based rate limiting for authentication and sensitive account endpoints.
    """

    rates = {
        "register": "5/hour",
        "resend_verification": "3/hour",
        "login": "10/minute",
        "google_auth": "10/minute",
        "email_change": "5/hour",
        "password_reset_request": "3/hour",
        "password_reset_confirm": "10/hour",
    }

    def get_rate(self):
        try:
            return self.rates[self.scope]
        except KeyError:
            raise ImproperlyConfigured(
                f"No rate configured for throttle scope: {self.scope!r}"
            )
