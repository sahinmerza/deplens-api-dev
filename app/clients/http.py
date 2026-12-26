import time
import httpx

RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}


def request_with_retry(
    method: str,
    url: str,
    max_attempts: int = 3,
    base_delay: float = 1.0,
    **kwargs
) -> httpx.Response:

    if max_attempts <= 0:
        raise ValueError("max_attempts must be positive")

    for attempt in range(max_attempts):

        try:
            response = httpx.request(
                method,
                url,
                **kwargs
            )

            response.raise_for_status()
            return response

        except httpx.HTTPStatusError as exc:

            if (
                exc.response.status_code
                not in RETRYABLE_STATUS_CODES
            ):
                raise

            if attempt == max_attempts - 1:
                raise

        except (httpx.TimeoutException, httpx.NetworkError):

            if attempt == max_attempts - 1:
                raise

        delay = base_delay * (2 ** attempt)
        time.sleep(delay)