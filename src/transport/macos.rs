//! macOS native HTTPS transport backed by Apple's `NSURLSession`.
//!
//! Uses an ephemeral session with a dedicated `NSURLSessionDataDelegate` that blocks automatic
//! redirects (handing `Location` back to the shared Rust redirect validator) and streams chunks
//! over a bounded channel so memory usage stays constant regardless of download size.

use std::io::Write;
use std::sync::mpsc::{self, SyncSender};

use block2::DynBlock;
use objc2::rc::Retained;
use objc2::runtime::{NSObject, NSObjectProtocol, ProtocolObject};
use objc2::{AnyThread, DefinedClass, define_class, msg_send};
use objc2_foundation::{
    NSData, NSError, NSHTTPURLResponse, NSMutableURLRequest, NSString, NSURL, NSURLRequest,
    NSURLResponse, NSURLSession, NSURLSessionConfiguration, NSURLSessionDataDelegate,
    NSURLSessionDataTask, NSURLSessionDelegate, NSURLSessionResponseDisposition,
    NSURLSessionTask, NSURLSessionTaskDelegate,
};

use crate::error::Error;
use crate::transport::{HttpRequest, Method, RawResponse, is_redirect_status};

enum StreamEvent {
    Headers {
        status: u16,
        location: Option<String>,
        content_length: Option<u64>,
    },
    Chunk(Vec<u8>),
    Done(Option<String>),
}

struct DelegateIvars {
    tx: SyncSender<StreamEvent>,
    max_bytes: u64,
    is_head: bool,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[name = "DappiUrlSessionDelegate"]
    #[ivars = DelegateIvars]
    struct UrlSessionDelegate;

    unsafe impl NSObjectProtocol for UrlSessionDelegate {}

    unsafe impl NSURLSessionDelegate for UrlSessionDelegate {}

    unsafe impl NSURLSessionTaskDelegate for UrlSessionDelegate {
        #[unsafe(method(URLSession:task:willPerformHTTPRedirection:newRequest:completionHandler:))]
        unsafe fn will_perform_http_redirection(
            &self,
            _session: &NSURLSession,
            _task: &NSURLSessionTask,
            response: &NSHTTPURLResponse,
            _request: &NSURLRequest,
            completion_handler: &DynBlock<dyn Fn(*mut NSURLRequest)>,
        ) {
            let status = response.statusCode().clamp(0, u16::MAX as isize) as u16;
            let loc_key = NSString::from_str("Location");
            let location = response
                .valueForHTTPHeaderField(&loc_key)
                .map(|s| s.to_string());
            let _ = self.ivars().tx.send(StreamEvent::Headers {
                status,
                location,
                content_length: None,
            });
            // Pass nil to refuse automatic redirect so our shared validator inspects every hop.
            completion_handler.call((std::ptr::null_mut(),));
        }

        #[unsafe(method(URLSession:task:didCompleteWithError:))]
        fn did_complete_with_error(
            &self,
            _session: &NSURLSession,
            _task: &NSURLSessionTask,
            error: Option<&NSError>,
        ) {
            let err_msg = error.map(|e| e.localizedDescription().to_string());
            let _ = self.ivars().tx.send(StreamEvent::Done(err_msg));
        }
    }

    unsafe impl NSURLSessionDataDelegate for UrlSessionDelegate {
        #[unsafe(method(URLSession:dataTask:didReceiveResponse:completionHandler:))]
        unsafe fn did_receive_response(
            &self,
            _session: &NSURLSession,
            _data_task: &NSURLSessionDataTask,
            response: &NSURLResponse,
            completion_handler: &DynBlock<dyn Fn(NSURLSessionResponseDisposition)>,
        ) {
            let expected = response.expectedContentLength();
            let content_length = (expected >= 0).then_some(expected as u64);
            let (status, location) = match response.downcast_ref::<NSHTTPURLResponse>() {
                Some(http) => {
                    let st = http.statusCode().clamp(0, u16::MAX as isize) as u16;
                    let loc_key = NSString::from_str("Location");
                    let loc = http
                        .valueForHTTPHeaderField(&loc_key)
                        .map(|s| s.to_string());
                    (st, loc)
                }
                None => (0, None),
            };
            let _ = self.ivars().tx.send(StreamEvent::Headers {
                status,
                location,
                content_length,
            });
            let skip_cap = self.ivars().is_head || is_redirect_status(status);
            let disposition = if !skip_cap
                && content_length.is_some_and(|n| n > self.ivars().max_bytes)
            {
                NSURLSessionResponseDisposition::Cancel
            } else {
                NSURLSessionResponseDisposition::Allow
            };
            completion_handler.call((disposition,));
        }

        #[unsafe(method(URLSession:dataTask:didReceiveData:))]
        fn did_receive_data(
            &self,
            _session: &NSURLSession,
            data_task: &NSURLSessionDataTask,
            data: &NSData,
        ) {
            if self.ivars().is_head {
                return;
            }
            let bytes = data.to_vec();
            if self.ivars().tx.send(StreamEvent::Chunk(bytes)).is_err() {
                data_task.cancel();
            }
        }
    }
);

impl UrlSessionDelegate {
    fn new(tx: SyncSender<StreamEvent>, max_bytes: u64, is_head: bool) -> Retained<Self> {
        let this = Self::alloc().set_ivars(DelegateIvars {
            tx,
            max_bytes,
            is_head,
        });
        unsafe { msg_send![super(this), init] }
    }
}

pub(crate) fn execute_once(
    req: &HttpRequest<'_>,
    sink: &mut dyn Write,
) -> Result<RawResponse, Error> {
    let url_str = NSString::from_str(req.url);
    let url = NSURL::URLWithString(&url_str)
        .ok_or_else(|| Error::RedirectBlocked(format!("invalid NSURL: {}", req.url)))?;

    let ns_req = NSMutableURLRequest::requestWithURL(&url);
    let method = match req.method {
        Method::Get => NSString::from_str("GET"),
        Method::Head => NSString::from_str("HEAD"),
    };
    ns_req.setHTTPMethod(&method);
    ns_req.setTimeoutInterval(req.timeout.as_secs_f64().max(1.0));
    let ua_val = NSString::from_str(req.user_agent);
    let ua_key = NSString::from_str("User-Agent");
    ns_req.setValue_forHTTPHeaderField(Some(&ua_val), &ua_key);

    let config = NSURLSessionConfiguration::ephemeralSessionConfiguration();
    let timeout_secs = req.timeout.as_secs_f64().max(1.0);
    config.setTimeoutIntervalForRequest(timeout_secs.min(30.0));
    config.setTimeoutIntervalForResource(timeout_secs);
    config.setHTTPShouldSetCookies(false);

    // Bounded channel provides natural backpressure (~4 chunks in flight).
    let (tx, rx) = mpsc::sync_channel::<StreamEvent>(4);
    let delegate = UrlSessionDelegate::new(tx, req.max_bytes, req.method == Method::Head);
    let delegate_proto = ProtocolObject::from_ref(&*delegate);

    let session = unsafe {
        NSURLSession::sessionWithConfiguration_delegate_delegateQueue(
            &config,
            Some(delegate_proto),
            None,
        )
    };
    let task = session.dataTaskWithRequest(&ns_req);
    task.resume();

    let mut status = 0u16;
    let mut location = None;
    let mut content_length = None;
    let mut bytes_written = 0u64;
    let mut result: Result<(), Error> = Ok(());

    while let Ok(event) = rx.recv() {
        match event {
            StreamEvent::Headers {
                status: st,
                location: loc,
                content_length: len,
            } => {
                if status == 0 {
                    status = st;
                    location = loc;
                    content_length = len;
                }
                if let Some(n) = len
                    && n > req.max_bytes
                    && req.method == Method::Get
                    && !is_redirect_status(st)
                {
                    result = Err(Error::SizeExceeded {
                        limit: req.max_bytes,
                        actual: n,
                    });
                    task.cancel();
                    break;
                }
            }
            StreamEvent::Chunk(chunk) => {
                if req.method == Method::Head || is_redirect_status(status) {
                    continue;
                }
                let next = bytes_written.saturating_add(chunk.len() as u64);
                if next > req.max_bytes {
                    result = Err(Error::SizeExceeded {
                        limit: req.max_bytes,
                        actual: next,
                    });
                    task.cancel();
                    break;
                }
                if let Err(err) = sink.write_all(&chunk) {
                    result = Err(Error::io("writing NSURLSession response", err));
                    task.cancel();
                    break;
                }
                bytes_written = next;
            }
            StreamEvent::Done(err_msg) => {
                if let Some(msg) = err_msg
                    && result.is_ok()
                {
                    result = Err(Error::Network(msg));
                }
                break;
            }
        }
    }

    session.invalidateAndCancel();
    result?;

    if status == 0 {
        return Err(Error::Network(
            "NSURLSession returned no HTTP status".to_owned(),
        ));
    }

    Ok(RawResponse {
        status,
        location,
        content_length,
        bytes_written,
    })
}
