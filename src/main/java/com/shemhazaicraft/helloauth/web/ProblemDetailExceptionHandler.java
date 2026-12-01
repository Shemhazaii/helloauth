package com.shemhazaicraft.helloauth.web;

import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.context.request.WebRequest;
import org.springframework.web.servlet.mvc.method.annotation.ResponseEntityExceptionHandler;

/**
 * Single error policy for the JSON APIs: RFC 9457 problem details.
 *
 * Extends ResponseEntityExceptionHandler so Spring's own mappings stay
 * in force (ResponseStatusException -> its declared status, validation
 * -> 400 with field errors, framework 4xx). On top of that:
 *
 * - IllegalArgumentException: raised by controllers/services for bad
 *   caller input, previously a bare 500. Mapped to 400, message is
 *   caller-facing by convention in this codebase.
 * - IllegalStateException / any RuntimeException: internal faults
 *   (QR/cookie/crypto/storage failures). Logged with the full stack,
 *   response stays generic so internals never leak.
 */
@Slf4j
@RestControllerAdvice
public class ProblemDetailExceptionHandler extends ResponseEntityExceptionHandler {

    @ExceptionHandler(IllegalArgumentException.class)
    public ProblemDetail handleIllegalArgument(IllegalArgumentException ex) {
        ProblemDetail problem =
                ProblemDetail.forStatusAndDetail(HttpStatus.BAD_REQUEST, ex.getMessage());
        problem.setTitle("Bad Request");
        return problem;
    }

    // ResponseEntityExceptionHandler (Spring 7) already maps
    // MaxUploadSizeExceededException through this protected hook -> the
    // default body is a generic 500. Override for an explicit 413 with a
    // caller-facing detail.
    @Override
    protected ResponseEntity<Object> handleMaxUploadSizeExceededException(
            MaxUploadSizeExceededException ex, HttpHeaders headers,
            HttpStatusCode status, WebRequest request) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(
                HttpStatus.CONTENT_TOO_LARGE,
                "Uploaded file exceeds the allowed size limit");
        problem.setTitle("Payload Too Large");
        return ResponseEntity
                .status(HttpStatus.CONTENT_TOO_LARGE)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    @ExceptionHandler({IllegalStateException.class, RuntimeException.class})
    public ProblemDetail handleInternalFault(RuntimeException ex) {
        log.error("Unhandled internal fault", ex);
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(
                HttpStatus.INTERNAL_SERVER_ERROR, "Internal server error");
        problem.setTitle("Internal Server Error");
        return problem;
    }
}
