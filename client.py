import logging
import sys

import colorlog

from tokenauth import Token, TokenClient

if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} SHA256:<fingerprint>   (list agent keys with: ssh-add -l -E sha256)")
    fingerprint = sys.argv[1]

    logger = logging.getLogger(__name__)
    logger.setLevel(logging.INFO)
    logger.handlers = [h for h in logger.handlers if not isinstance(h, logging.StreamHandler)]
    handler = colorlog.StreamHandler()
    handler.setFormatter(
        colorlog.ColoredFormatter("%(log_color)s[%(asctime)s] %(levelname)s in %(module)s: %(message)s")
    )
    logger.addHandler(handler)

    tc = TokenClient(logger=logger)
    if not tc.use(fingerprint):
        sys.exit(f"no key with fingerprint {fingerprint} in the ssh-agent")
    try:
        token = tc.access_token
        logger.info(f"{token=!s}")
        if isinstance(token, Token):
            print(f"{token.iat=}")
            print(f"{token.exp=}")
            print(f"{token.ipn=}")
            print(f"{token.valid=}")
            print(f"{tc.verify(token)=}")
    finally:
        tc.close()
