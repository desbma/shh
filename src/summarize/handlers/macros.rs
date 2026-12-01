//! Macros extracting syscall argument values, with a `HandlerError` on mismatch

macro_rules! err_expr_type {
    ($arg:expr $(,)?) => {
        HandlerError::ExpressionTypeMismatch {
            arg: ($arg).to_owned(),
        }
    };
}

macro_rules! err_value {
    ($src:expr, $type_src:ty => $type_dst:ty $(,)?) => {
        HandlerError::ValueInterpretationFailed {
            src: format!("{:?}", $src),
            type_src: type_name::<$type_src>(),
            type_dst: type_name::<$type_dst>(),
        }
    };
    ($src:expr, $type_dst:ty $(,)?) => {
        HandlerError::ValueInterpretationFailed {
            src: format!("{:?}", $src),
            type_src: type_name_of_val(&($src)),
            type_dst: type_name::<$type_dst>(),
        }
    };
}

macro_rules! unpack_expr {
    ($expr:expr, $pat:pat => $result:expr $(,)?) => {
        match $expr {
            $pat => $result,
            other => return Err(err_expr_type!(other)),
        }
    };
}

macro_rules! unpack_struct_member {
    ($members:expr, $member:literal $(,)?) => {
        $members
            .get($member)
            .ok_or_else(|| HandlerError::MissingStructMember {
                member: $member,
                struct_: $members.to_owned(),
            })?
    };
}
