package securevault.common.protocol;

import java.util.Optional;

public enum ProtocolAction {
    LOGIN(false),
    MFA_VERIFY(false),
    CREATE_ORDER(true),
    LIST_PENDING(true),
    GET_ORDER(true),
    DECISION_CHALLENGE(true),
    RESOLVE_ORDER(true),
    AUDIT(true),
    LOGOUT(true);

    private final boolean requiresToken;

    ProtocolAction(boolean requiresToken) {
        this.requiresToken = requiresToken;
    }

    public boolean requiresToken() {
        return requiresToken;
    }

    public static Optional<ProtocolAction> parse(String wireName) {
        Optional<ProtocolAction> action = Optional.empty();
        for (ProtocolAction candidate : values()) {
            if (candidate.name().equals(wireName)) {
                action = Optional.of(candidate);
            }
        }
        return action;
    }
}
