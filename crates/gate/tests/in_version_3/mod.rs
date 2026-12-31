//! For tests that hold the id of a request and not the request: an answer to it as an event of version 3.
use entropa_approvals::Event;

pub trait InVersion3 {
    fn v3(self) -> Event;
}
impl InVersion3 for Event {
    fn v3(mut self) -> Event {
        self.version = 3;
        self
    }
}
