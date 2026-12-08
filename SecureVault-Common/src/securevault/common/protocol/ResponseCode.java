package securevault.common.protocol;

public enum ResponseCode {
    OK,
    INVALID_REQUEST,
    UNAUTHENTICATED,
    FORBIDDEN,
    CONFLICT,
    RATE_LIMITED,
    UNAVAILABLE;

    public boolean isSuccess() {
        return this == OK;
    }
}
