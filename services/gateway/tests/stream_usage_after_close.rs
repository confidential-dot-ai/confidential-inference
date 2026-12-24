//! Streams that clients close early. The gateway reads a closed stream on
//! only when the rest is short: it saw per-chunk usage, or a choice finished.
//! Otherwise it drops the upstream request at once, as a router that drops
//! `continuous_usage_stats` would otherwise decode to the end.
mod common;

use std::{sync::Arc, time::Duration};

use common::{
    PER_CHUNK_USAGE, Script, Step, TestResult, content, done, finish, frame, request, script,
    start, until, usage,
};
use confidential_gateway::{protection::ProtectionConfig, usage::Outcome};
use serde_json::{Value, json};

const CHAT: &str = "/v1/chat/completions";
const ROUTES: [&str; 4] = [CHAT, "/v1/completions", "/v1/responses", "/v1/messages"];

/// Short keep-alives, so the gateway notices a closed client at once.
fn protection() -> ProtectionConfig {
    ProtectionConfig {
        stream_keep_alive: Duration::from_millis(20),
        stream_header_wait: Duration::from_millis(50),
        stream_idle_timeout: Duration::from_secs(2),
        per_key_concurrency: 1,
        ..ProtectionConfig::default()
    }
}

/// Where the client closes: after the finish chunk the gateway reads on.
const STOP: &str = "\"stop\"";
const HI: &str = "\"hi\"";
/// The gateway's keep-alive or the upstream's comment, in streams with no
/// data before it.
const COMMENT: &str = ": ";

#[tokio::test]
async fn a_closed_stream_is_read_on_only_when_the_rest_is_short() -> TestResult {
    use Step::{Fail, Hang, HoldHeaders, Pings, Release};
    const N: Option<u64> = None;
    let other_model = frame(
        "other-model",
        r#"[{"index":0,"delta":{"content":"hi"}}]"#,
        PER_CHUNK_USAGE,
    );
    // The close point, the upstream, and the event's input and output tokens
    // and the key's spend.
    let cases = [
        (
            STOP,
            vec![content(""), finish(), Release, usage(), Pings],
            (Some(60), Some(50), 110),
        ),
        (STOP, vec![content(""), finish(), Hang], (N, N, 0)),
        (STOP, vec![content(""), finish(), Release], (N, N, 0)),
        (STOP, vec![content(""), finish(), Release, Fail], (N, N, 0)),
        // A router that drops `continuous_usage_stats`. The upstream writes
        // comments, so it notices when the gateway drops the request.
        (HI, vec![content(""), Pings], (N, N, 0)),
        (
            HI,
            vec![content(PER_CHUNK_USAGE), Pings],
            (Some(60), Some(1), 61),
        ),
        // No counts of an unapproved model in the event; the budget is charged.
        (HI, vec![other_model, Pings], (N, N, 61)),
        (COMMENT, vec![Pings], (N, N, 0)),
        (
            COMMENT,
            vec![HoldHeaders, content(PER_CHUNK_USAGE), done()],
            (N, N, 0),
        ),
    ];
    for (case, (at, steps, (input, output, spent))) in cases.into_iter().enumerate() {
        let read_on = at == STOP;
        let pings = matches!(steps.last(), Some(Pings));
        let release = steps.contains(&Release);
        let gateway = start(script(steps), protection()).await?;
        let body = request(CHAT, &json!({}));
        gateway.read(CHAT, &body, Some(at)).await?;
        if read_on {
            until("the read after the close", || async { gateway.reading() }).await?;
            // The read keeps the request's concurrency.
            let refused: Value = gateway.send(CHAT, &body).await?.json().await?;
            assert_eq!(refused["error"]["code"], "inference_capacity", "{case}");
            if release {
                gateway.upstream.release.notify_one();
            }
        }
        if !read_on || pings {
            // The upstream request ends at once, or at the observed usage:
            // well before the idle deadline.
            tokio::time::timeout(Duration::from_secs(1), gateway.upstream.dropped.notified())
                .await
                .map_err(|_| format!("case {case}: the upstream request was not dropped"))?;
        }
        let event = gateway.event(Outcome::Cancelled).await?;
        assert_eq!(
            (event.input_tokens, event.output_tokens),
            (input, output),
            "{case}"
        );
        assert_eq!(event.final_usage, output == Some(50), "{case}");
        assert_eq!(gateway.keys.spent(), spent, "{case}");
        assert_eq!(gateway.send(CHAT, &body).await?.status(), 200, "{case}");
    }
    Ok(())
}

/// A close after the error event keeps the stream's outcome.
#[tokio::test]
async fn a_close_after_the_error_event_keeps_the_outcome() -> TestResult {
    use Outcome::{Failed, Interrupted};
    let Step::Send(chunk) = content(PER_CHUNK_USAGE) else {
        unreachable!()
    };
    // Usage and an error in one read: the usage still counts.
    let error = Step::Send(format!("{chunk}data: {{\"error\":{{\"code\":500}}}}\n\n"));
    // Lets the gateway answer 200 before the stream fails.
    let pause = Step::Pause(Duration::from_millis(100));
    for (steps, outcome, input) in [
        (vec![pause.clone(), error], Failed, Some(60)),
        (
            vec![content(""), pause.clone(), Step::Fail],
            Interrupted,
            None,
        ),
        (vec![content(""), pause], Interrupted, None),
    ] {
        let gateway = start(script(steps), protection()).await?;
        gateway
            .read(CHAT, &request(CHAT, &json!({})), Some("\"error\""))
            .await?;
        assert_eq!(gateway.event(outcome).await?.input_tokens, input);
    }
    Ok(())
}

/// A `prompt` array in a chat request does not add choices: the one choice's
/// per-chunk usage completes the request, so a close drops it at once.
#[tokio::test]
async fn a_revoked_key_ends_the_read_after_a_close() -> TestResult {
    let steps = vec![content(""), finish(), Step::Hang];
    let protection = ProtectionConfig {
        stream_idle_timeout: Duration::from_secs(30),
        ..protection()
    };
    let gateway = start(script(steps), protection).await?;
    gateway
        .read(CHAT, &request(CHAT, &json!({})), Some(STOP))
        .await?;
    until("the read after the close", || async { gateway.reading() }).await?;
    gateway.keys.revoke();
    // Before the gateway's own 10 s limit on the read.
    tokio::time::timeout(Duration::from_secs(5), gateway.event(Outcome::Cancelled)).await??;
    Ok(())
}

#[tokio::test]
async fn a_prompt_field_of_a_chat_request_adds_no_choices() -> TestResult {
    let steps = vec![content(PER_CHUNK_USAGE), Step::Pings];
    let gateway = start(script(steps), protection()).await?;
    gateway
        .read(
            CHAT,
            &request(CHAT, &json!({"prompt": ["a", "b"]})),
            Some(HI),
        )
        .await?;
    tokio::time::timeout(Duration::from_secs(1), gateway.upstream.dropped.notified()).await?;
    let event = gateway.event(Outcome::Cancelled).await?;
    assert_eq!(
        (event.input_tokens, event.output_tokens),
        (Some(60), Some(1))
    );
    Ok(())
}

/// With several choices, the read goes on until each reported usage.
#[tokio::test]
async fn a_close_before_every_choice_reported_reads_on_to_the_others() -> TestResult {
    let chunk = |index: u64, completion: u64| {
        let choices = format!(r#"[{{"index":{index},"delta":{{"content":"hi"}}}}]"#);
        frame(
            "model-a",
            &choices,
            &format!(r#","usage":{{"prompt_tokens":60,"completion_tokens":{completion}}}"#),
        )
    };
    // Two choices of one prompt, or one choice of each of two prompts.
    let cases = [
        (CHAT, json!({"n": 2}), 60),
        ("/v1/completions", json!({"prompt": ["a", "b"]}), 120),
    ];
    for (route, extra, input) in cases {
        let steps = vec![chunk(0, 1), Step::Release, chunk(1, 2), Step::Pings];
        let gateway = start(script(steps), protection()).await?;
        gateway
            .read(route, &request(route, &extra), Some(HI))
            .await?;
        until("the read after the close", || async { gateway.reading() }).await?;
        gateway.upstream.release.notify_one();
        tokio::time::timeout(Duration::from_secs(1), gateway.upstream.dropped.notified()).await?;
        let event = gateway.event(Outcome::Cancelled).await?;
        assert_eq!(
            (event.input_tokens, event.output_tokens),
            (Some(input), Some(3)),
            "{route}"
        );
        assert_eq!(gateway.keys.spent(), input + 3, "{route}");
    }
    Ok(())
}

const PROMPT_TOKENS: u64 = 12;
const WORDS: [&str; 3] = ["Hel", "lo", " world"];
/// The worker sends this comment after the finish chunks.
const FINISHED: &str = ": finished";

/// A worker's stream of `n` choices: per-chunk usage when it honours
/// `continuous_usage_stats`, and `hold` before the final usage frame. Choice
/// `i` reports `k * (i + 1)` completion tokens after its `k`th chunk.
fn worker(honours: bool, hold: Option<Step>) -> Script {
    Arc::new(move |path, payload| {
        // The gateway asks every stream for per-chunk usage.
        assert_eq!(payload["stream_options"]["continuous_usage_stats"], true);
        let completions = path == "/v1/completions";
        let continuous = honours && payload["stream_options"]["continuous_usage_stats"] == true;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let n = payload["n"].as_f64().map_or(1, |n| n as u64);
        let object = if completions {
            "text_completion"
        } else {
            "chat.completion.chunk"
        };
        let send = |choices: Value, usage: Option<u64>| {
            let last = choices == json!([]);
            let mut frame =
                json!({"id":"x-1","object":object,"created":0,"model":"model-a","choices":choices});
            // A text completion chunk always has `usage`, `null` without
            // continuous usage; a chat chunk has it only with.
            if let Some(tokens) = usage.filter(|_| continuous || last) {
                frame["usage"] = json!({"prompt_tokens": PROMPT_TOKENS, "completion_tokens": tokens, "total_tokens": PROMPT_TOKENS + tokens});
            } else if completions {
                frame["usage"] = Value::Null;
            }
            Step::Send(format!("data: {frame}\n\n"))
        };
        let choice = |index: u64, text: Option<&str>, finish: Value| {
            if completions {
                json!([{"index":index,"text":text.unwrap_or(""),"finish_reason":finish}])
            } else {
                let delta = text.map_or_else(|| json!({}), |text| json!({"content": text}));
                json!([{"index":index,"delta":delta,"finish_reason":finish}])
            }
        };
        let mut steps = Vec::new();
        if !completions {
            let role = json!({"role":"assistant","content":""});
            steps.extend(
                (0..n).map(|i| send(json!([{"index":i,"delta":role,"finish_reason":null}]), None)),
            );
        }
        for (k, word) in (1..).zip(WORDS) {
            steps.extend(
                (0..n).map(|i| send(choice(i, Some(word), Value::Null), Some(k * (i + 1)))),
            );
        }
        // The worker puts per-chunk usage on a text completion's finish
        // chunk, not on a chat one.
        let finished = |i: u64| completions.then_some(3 * (i + 1));
        steps.extend((0..n).map(|i| send(choice(i, None, json!("stop")), finished(i))));
        steps.push(Step::Send(format!("{FINISHED}\n\n")));
        steps.extend(hold.clone());
        if payload["stream_options"]["include_usage"] == true {
            steps.push(send(json!([]), Some((0..n).map(|i| 3 * (i + 1)).sum())));
        }
        steps.push(done());
        steps
    })
}

#[tokio::test]
async fn per_chunk_usage_counts_a_stream_closed_before_its_final_usage() -> TestResult {
    let cases = ROUTES.map(|route| (route, json!({}), 3)).into_iter();
    // `n: 2.0` passes as 2: choice 0 reported 3 tokens, choice 1 reported 6.
    // Past 4096 choices the gateway stops adding them up, and reads on to the
    // final usage frame.
    let many: u64 = 4097;
    let output = (0..many).map(|index| 3 * (index + 1)).sum();
    let more = [
        (CHAT, json!({"n": 2.0}), 9),
        (CHAT, json!({"n": many}), output),
    ];
    for (route, extra, output) in cases.chain(more) {
        let read_on = extra["n"] == many;
        let gateway = start(worker(true, Some(Step::Release)), protection()).await?;
        gateway
            .read(route, &request(route, &extra), Some(FINISHED))
            .await?;
        if read_on {
            until("the read after the close", || async { gateway.reading() }).await?;
            gateway.upstream.release.notify_one();
        }
        let event = gateway.event(Outcome::Cancelled).await?;
        assert_eq!(event.final_usage, read_on, "{route} {extra}");
        assert_eq!(
            (event.input_tokens, event.output_tokens),
            (Some(PROMPT_TOKENS), Some(output)),
            "{route} {extra}"
        );
        assert_eq!(
            gateway.keys.spent(),
            PROMPT_TOKENS + output,
            "{route} {extra}"
        );
    }
    Ok(())
}

/// Replace the identifiers and times the gateway makes for each Messages
/// and Responses stream.
fn normalize(text: &str) -> String {
    let ids = regex::Regex::new(r"[a-z]+_[0-9a-f]{32}").unwrap_or_else(|_| unreachable!());
    let times = regex::Regex::new(r#""created_at":\d+"#).unwrap_or_else(|_| unreachable!());
    times
        .replace_all(&ids.replace_all(text, "ID"), r#""created_at":0"#)
        .into_owned()
}

fn frames(text: &str) -> Vec<Value> {
    text.lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .filter_map(|frame| serde_json::from_str(frame).ok())
        .collect()
}

#[tokio::test]
async fn per_chunk_usage_reaches_only_the_clients_that_ask_for_it() -> TestResult {
    // The default keep-alive: a comment in one stream only would differ.
    let honours = start(worker(true, None), ProtectionConfig::default()).await?;
    let ignores = start(worker(false, None), ProtectionConfig::default()).await?;
    for route in ROUTES {
        for extra in [
            json!({}),
            json!({"stream_options": {"include_usage": true}}),
        ] {
            let body = request(route, &extra);
            let with = honours.read(route, &body, None).await?;
            let without = ignores.read(route, &body, None).await?;
            assert_eq!(normalize(&with), normalize(&without), "{route} {extra}");
            for frame in frames(&with) {
                if frame["choices"]
                    .as_array()
                    .is_some_and(|choices| !choices.is_empty())
                {
                    assert!(frame["usage"].is_null(), "{route} {extra}: {frame}");
                }
            }
            for gateway in [&honours, &ignores] {
                let event = gateway.event(Outcome::Completed).await?;
                assert_eq!(
                    (event.final_usage, event.output_tokens),
                    (true, Some(3)),
                    "{route}"
                );
            }
        }
    }
    // A client that asks for per-chunk usage gets it, with or without the
    // final usage frame.
    for (route, finish_usage) in [(CHAT, 0), ("/v1/completions", 1)] {
        for include_usage in [true, false] {
            let options = json!({"include_usage": include_usage, "continuous_usage_stats": true});
            let body = request(route, &json!({"stream_options": options}));
            let frames = frames(&honours.read(route, &body, None).await?);
            // The words, a text completion's finish chunk, the final frame.
            let with_usage = frames
                .iter()
                .filter(|frame| frame["usage"].is_object())
                .count();
            let expected = WORDS.len() + finish_usage + usize::from(include_usage);
            assert_eq!(with_usage, expected, "{route} {include_usage}");
            honours.event(Outcome::Completed).await?;
        }
    }
    Ok(())
}
