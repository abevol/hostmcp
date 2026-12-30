pub mod audit;
pub mod auth;
pub mod auth_page;
pub mod config;
pub mod coord;
pub mod dashboard_page;
pub mod logging;
pub mod port_proxy;
pub mod shell_pool;
pub mod types;
pub mod workspace_index;

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC};

const RFC3986_UNRESERVED_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

pub fn encode_query_component(value: &str) -> String {
    percent_encoding::utf8_percent_encode(value, RFC3986_UNRESERVED_ENCODE_SET).to_string()
}

#[cfg(test)]
mod tests {
    use super::encode_query_component;

    #[test]
    fn encodes_query_component_preserving_rfc3986_unreserved_chars() {
        let uuid = "7cbf515b-076b-4aed-900f-beddbd5a06bc";
        assert_eq!(encode_query_component(uuid), uuid);
        assert_eq!(encode_query_component("azAZ09-_.~"), "azAZ09-_.~");
        assert_eq!(encode_query_component("AbC-123_xYz"), "AbC-123_xYz");
        assert_eq!(
            encode_query_component("a+b/c=1&x y?#%"),
            "a%2Bb%2Fc%3D1%26x%20y%3F%23%25"
        );
    }
}
