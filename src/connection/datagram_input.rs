//! The H3 shard classifies a legal stream association before looking inside
//! the datagram. Unknown and closed streams own no buffering here.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Association {
    Unknown,
    Closed,
    Ordinary,
    Pending,
    Active,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Input {
    Drop,
    AbortRequest,
    DecodeContext,
}

impl Association {
    /// Unread HTTP framing can obscure FIN only on an active Capsule tunnel.
    pub(crate) fn native(self, unread: bool) -> Input {
        match self {
            Self::Unknown | Self::Closed => Input::Drop,
            Self::Ordinary => Input::AbortRequest,
            Self::Active if unread => Input::Drop,
            Self::Active | Self::Pending => Input::DecodeContext,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_decisions_match_request_state_before_context() {
        use Association::*;
        use Input::*;
        for (state, expected) in [
            (Unknown, [Drop, Drop]),
            (Closed, [Drop, Drop]),
            (Ordinary, [AbortRequest, AbortRequest]),
            (Pending, [DecodeContext, DecodeContext]),
            (Active, [DecodeContext, Drop]),
        ] {
            assert_eq!([state.native(false), state.native(true)], expected);
        }
    }
}
