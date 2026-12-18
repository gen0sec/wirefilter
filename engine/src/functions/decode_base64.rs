use crate::lhs_types::Bytes;
use crate::{FunctionArgs, FunctionDefinition, LhsValue, Type};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

/// Decodes a Base64-encoded string specified in `source`.
///
/// The `source` must be a field (not a literal). The function decodes using
/// the standard Base64 alphabet (RFC 4648) and returns the decoded bytes.
///
/// Example:
///
/// Given an HTTP header: `client_id: MTIzYWJj`
///
/// ```text
/// any(decode_base64(http.request.headers["client_id"][*])[*] eq "123abc")
/// ```
///
/// The above evaluates to true because `MTIzYWJj` decodes to `"123abc"`.
#[derive(Default, Debug)]
#[allow(dead_code)]
pub struct DecodeBase64Function {}

#[inline]
#[allow(dead_code)]
fn decode_base64_impl_inner(source: &[u8]) -> Bytes<'static> {
    match STANDARD.decode(source) {
        Ok(decoded) => Bytes::Owned(decoded.into_boxed_slice()),
        Err(_) => Bytes::Owned(Vec::new().into_boxed_slice()),
    }
}

#[inline]
fn decode_base64_impl<'a>(args: FunctionArgs<'_, 'a>) -> Option<LhsValue<'a>> {
    let source = args.next().expect("expected 1 argument, got 0");

    if args.next().is_some() {
        panic!("expected exactly 1 arg, got {}", 2 + args.count());
    }

    match source {
        Ok(LhsValue::Bytes(b)) => {
            let decoded = decode_base64_impl_inner(b.as_ref());
            Some(LhsValue::Bytes(decoded))
        }
        Err(Type::Bytes) => None,
        _ => unreachable!(),
    }
}

impl FunctionDefinition for DecodeBase64Function {
    fn is_pure(&self) -> bool {
        true
    }

    fn check_param(
        &self,
        _: &crate::ParserSettings,
        params: &mut dyn ExactSizeIterator<Item = super::FunctionParam<'_>>,
        next_param: &super::FunctionParam<'_>,
        _: Option<&mut super::FunctionDefinitionContext>,
    ) -> Result<(), super::FunctionParamError> {
        match params.len() {
            0 => {
                next_param
                    .arg_kind()
                    .expect(super::FunctionArgKind::Field)?;
                next_param.expect_val_type(std::iter::once(Type::Bytes.into()))?;
            }
            _ => unreachable!(),
        }

        Ok(())
    }

    fn return_type(
        &self,
        _: &mut dyn ExactSizeIterator<Item = super::FunctionParam<'_>>,
        _: Option<&super::FunctionDefinitionContext>,
    ) -> Type {
        Type::Bytes
    }

    fn arg_count(&self) -> (usize, Option<usize>) {
        (1, Some(0))
    }

    fn compile(
        &self,
        _: &mut dyn ExactSizeIterator<Item = super::FunctionParam<'_>>,
        _: Option<super::FunctionDefinitionContext>,
    ) -> Box<dyn for<'i, 'a> Fn(FunctionArgs<'i, 'a>) -> Option<LhsValue<'a>> + Sync + Send + 'static>
    {
        Box::new(decode_base64_impl)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owned_bytes(s: &str) -> LhsValue<'_> {
        LhsValue::Bytes(Bytes::Owned(s.as_bytes().to_vec().into_boxed_slice()))
    }

    fn decode(input: &[u8]) -> Vec<u8> {
        decode_base64_impl_inner(input).as_ref().to_vec()
    }

    #[test]
    fn test_decode_padded() {
        assert_eq!(decode(b"YQ=="), b"a");
        assert_eq!(decode(b"YWI="), b"ab");
        assert_eq!(decode(b"YWJj"), b"abc");
    }

    #[test]
    fn test_decode_binary_and_alphabet_ends() {
        assert_eq!(decode(b"AAEC/w=="), [0u8, 1, 2, 255]);
        assert_eq!(decode(b"+/+/"), [0xfb, 0xff, 0xbf]);
    }

    #[test]
    fn test_decode_unpadded_is_rejected() {
        assert!(decode(b"YQ").is_empty());
        assert!(decode(b"YWI").is_empty());
    }

    #[test]
    fn test_decode_bad_padding_is_rejected() {
        assert!(decode(b"YQ=").is_empty());
        assert!(decode(b"YWJj=").is_empty());
        assert!(decode(b"YWJj====").is_empty());
        assert!(decode(b"=").is_empty());
        assert!(decode(b"====").is_empty());
        assert!(decode(b"Y=Q=").is_empty());
    }

    #[test]
    fn test_decode_nonzero_trailing_bits_are_rejected() {
        // "YR==" has the same leading byte as "YQ==" but non-zero trailing bits.
        assert!(decode(b"YR==").is_empty());
        assert!(decode(b"YWJ=").is_empty());
    }

    #[test]
    fn test_decode_non_alphabet_is_rejected() {
        assert!(decode(b"YWJ!").is_empty());
        assert!(decode(b"YW Jj").is_empty());
        assert!(decode(b"YWJj\n").is_empty());
        assert!(decode(b"YWJj\0").is_empty());
        assert!(decode(b"\xff\xfe\xfd\xfc").is_empty());
        assert!(decode("YWJ\u{e9}".as_bytes()).is_empty());
    }

    #[test]
    fn test_decode_url_safe_alphabet_is_rejected() {
        assert!(decode(b"-_-_").is_empty());
        assert!(decode(b"AAEC_w==").is_empty());
    }

    #[test]
    fn test_decode_empty_input() {
        assert!(decode(b"").is_empty());
    }

    #[test]
    fn test_decode_one_invalid_char_discards_everything() {
        assert!(decode(b"MTIzYWJjMTIzYWJ!").is_empty());
    }

    #[test]
    fn test_decode_base64_basic() {
        let mut args = vec![Ok(LhsValue::Bytes(Bytes::Borrowed(b"MTIzYWJj")))].into_iter();
        assert_eq!(decode_base64_impl(&mut args), Some(owned_bytes("123abc")));
    }

    #[test]
    #[should_panic(expected = "expected 1 argument, got 0")]
    fn test_panic_no_args() {
        let mut args = vec![].into_iter();
        decode_base64_impl(&mut args);
    }

    #[test]
    #[should_panic(expected = "expected exactly 1 arg, got 2")]
    fn test_panic_more_args() {
        let mut args = vec![
            Ok(LhsValue::Bytes(Bytes::Borrowed(b"MTIzYWJj"))),
            Ok(LhsValue::Bytes(Bytes::Borrowed(b"MTIzYWJj"))),
        ]
        .into_iter();
        decode_base64_impl(&mut args);
    }
}
