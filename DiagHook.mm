// Diagnostic dylib for apps that die with an uncaught exception.
//
// Injected into a re-signed .ipa, so it must not depend on a jailbreak: no
// substrate, no /var/jb, no private frameworks. It does three things:
//
//   1. writes a timeline to <home>/Documents/diag.log (and to stderr, which
//      idevicesyslog picks up) from the moment dyld loads it;
//   2. records the exception name, reason, userInfo and call stack when the
//      app dies, and shows that text on screen for a screenshot;
//   3. prints the entitlements the running process actually has, which is the
//      fastest way to tell a stripped provision from a code bug.
//
// Everything is best-effort and crash-safe: each line is one write() on a file
// descriptor opened at load, so a crash mid-log cannot lose earlier lines.

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>

#include <dlfcn.h>
#include <execinfo.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <exception>

namespace
{
    int g_fd = -1;
    char g_path[ 512 ] { };
    bool g_installed = false;
    bool g_overlay_shown = false;

    // Async-signal-safe writer. vsnprintf is not formally async-signal-safe but
    // is what every iOS crash handler uses; the alternative is losing the line.
    void logf_( const char* format, ... )
    {
        char buffer[ 2048 ];
        va_list arguments;
        va_start( arguments, format );
        int length = vsnprintf( buffer, sizeof( buffer ) - 2, format, arguments );
        va_end( arguments );

        if ( length < 0 )
            return;
        if ( length > static_cast< int >( sizeof( buffer ) ) - 2 )
            length = static_cast< int >( sizeof( buffer ) ) - 2;

        buffer[ length++ ] = '\n';

        if ( g_fd >= 0 )
            write( g_fd, buffer, static_cast< size_t >( length ) );
        if ( g_fd != STDERR_FILENO )
            write( STDERR_FILENO, buffer, static_cast< size_t >( length ) );
    }

    void open_log( )
    {
        const char* home = getenv( "HOME" );
        if ( !home || home[ 0 ] == '\0' )
            home = "/var/mobile";

        char documents[ 400 ];
        snprintf( documents, sizeof( documents ), "%s/Documents", home );
        mkdir( documents, 0755 );

        const char* candidates[ ] = {
            "Documents/diag.log",
            "tmp/diag.log",
            "Library/Caches/diag.log",
        };

        for ( const char* relative : candidates )
        {
            snprintf( g_path, sizeof( g_path ), "%s/%s", home, relative );
            g_fd = open( g_path, O_WRONLY | O_CREAT | O_APPEND, 0644 );
            if ( g_fd >= 0 )
                return;
        }

        g_path[ 0 ] = '\0';
        g_fd = STDERR_FILENO;
    }

    void dump_backtrace( )
    {
        void* frames[ 64 ];
        const int count = backtrace( frames, 64 );
        if ( count <= 0 )
            return;

        const int fd = g_fd >= 0 ? g_fd : STDERR_FILENO;
        backtrace_symbols_fd( frames, count, fd );
    }

    // --- entitlements ----------------------------------------------------
    //
    // SecTask* lives in Security.framework and is not in the public headers,
    // so the two entry points are looked up at runtime. A nil result means the
    // call itself failed, which is itself worth reporting.
    NSString* entitlement_value( const char* key )
    {
        typedef void* ( *CreateFn )( CFAllocatorRef );
        typedef CFTypeRef ( *CopyFn )( void*, CFStringRef, CFErrorRef* );

        static CreateFn create = reinterpret_cast< CreateFn >( dlsym( RTLD_DEFAULT, "SecTaskCreateFromSelf" ) );
        static CopyFn copy = reinterpret_cast< CopyFn >( dlsym( RTLD_DEFAULT, "SecTaskCopyValueForEntitlements" ) );

        if ( !create || !copy )
            return @"<SecTask unavailable>";

        void* task = create( nullptr );
        if ( !task )
            return @"<SecTaskCreateFromSelf returned NULL>";

        CFStringRef cf_key = CFStringCreateWithCString( nullptr, key, kCFStringEncodingUTF8 );
        CFTypeRef value = copy( task, cf_key, nullptr );
        CFRelease( cf_key );

        if ( !value )
            return @"<missing>";
        return [ ( __bridge id )value description ];
    }

    NSString* entitlements_summary( )
    {
        return [ NSString stringWithFormat:
                 @"aps-environment: %@\n"
                 @"applesignin:     %@\n"
                 @"application-id:  %@\n"
                 @"get-task-allow:  %@",
                 entitlement_value( "aps-environment" ),
                 entitlement_value( "com.apple.developer.applesignin" ),
                 entitlement_value( "application-identifier" ),
                 entitlement_value( "get-task-allow" ) ];
    }

    // --- on-screen report ------------------------------------------------
    //
    // The device may have no console attached, so the report is also rendered
    // over the app. The run loop is pumped for a while: the process is already
    // dying, and the only thing left to do is give the user time to screenshot.
    void show_overlay( NSString* report )
    {
        if ( g_overlay_shown || ![ NSThread isMainThread ] )
            return;
        g_overlay_shown = true;

        @try
        {
            UIWindow* window = [ [ UIWindow alloc ] initWithFrame: [ UIScreen mainScreen ].bounds ];
            window.windowLevel = 1000000.0;

            UIViewController* controller = [ UIViewController new ];
            UITextView* text = [ [ UITextView alloc ] initWithFrame: window.bounds ];
            text.text = report;
            text.editable = NO;
            text.backgroundColor = [ UIColor blackColor ];
            text.textColor = [ UIColor whiteColor ];
            text.font = [ UIFont monospacedSystemFontOfSize: 11.0 weight: UIFontWeightRegular ];
            text.textContainerInset = UIEdgeInsetsMake( 70.0, 10.0, 20.0, 10.0 );

            controller.view = text;
            window.rootViewController = controller;
            [ window makeKeyAndVisible ];

            [ [ NSRunLoop currentRunLoop ] runUntilDate: [ NSDate dateWithTimeIntervalSinceNow: 30.0 ] ];
        }
        @catch ( NSException* exception )
        {
            logf_( "overlay failed: %s", exception.reason.UTF8String );
        }
    }

    // The last few kilobytes of the log, so the on-screen report is useful on
    // its own: the app dies instantly and there is no console to read.
    NSString* log_tail( )
    {
        if ( g_path[ 0 ] == '\0' )
            return @"";

        const int fd = open( g_path, O_RDONLY );
        if ( fd < 0 )
            return @"";

        const off_t size = lseek( fd, 0, SEEK_END );
        const off_t start = size > 2500 ? size - 2500 : 0;
        lseek( fd, start, SEEK_SET );

        char buffer[ 3000 ];
        const ssize_t got = read( fd, buffer, sizeof( buffer ) - 1 );
        close( fd );
        if ( got <= 0 )
            return @"";
        buffer[ got ] = '\0';

        NSString* text = [ [ NSString alloc ] initWithBytes: buffer
                                                     length: static_cast< NSUInteger >( got )
                                                   encoding: NSUTF8StringEncoding ];
        return text ?: [ [ NSString alloc ] initWithBytes: buffer
                                                    length: static_cast< NSUInteger >( got )
                                                  encoding: NSISOLatin1StringEncoding ];
    }

    // Writing the pasteboard needs no permission; reading it elsewhere does,
    // which is why this is a fallback and not the only channel.
    void copy_to_pasteboard( NSString* report )
    {
        @try
        {
            [ UIPasteboard generalPasteboard ].string = report;
        }
        @catch ( NSException* exception )
        {
            logf_( "pasteboard failed: %s", exception.reason.UTF8String ?: "?" );
        }
    }

    // Keeps the process alive long enough to show the report and to let the
    // user copy it. On a background thread the window has to be built by the
    // main thread, so this thread sleeps instead of letting abort() run.
    void present_report( NSString* report )
    {
        if ( [ NSThread isMainThread ] )
        {
            copy_to_pasteboard( report );
            show_overlay( report );
            return;
        }

        dispatch_async( dispatch_get_main_queue( ), ^{
            copy_to_pasteboard( report );
            show_overlay( report );
        } );

        sleep( 32 );
    }

    NSString* crash_report( NSString* title )
    {
        return [ NSString stringWithFormat:
                 @"%@\n\ndocuments: %s\n\n--- tail of the log ---\n%@",
                 title, g_path[ 0 ] ? g_path : "(no log)",
                 log_tail( ) ];
    }

    // --- handlers --------------------------------------------------------
    void on_uncaught( NSException* exception )
    {
        logf_( "" );
        logf_( "=== UNCAUGHT %s", exception.name.UTF8String );
        logf_( "reason: %s", exception.reason.UTF8String ?: "(null)" );

        NSString* user_info = exception.userInfo.description;
        if ( user_info.length > 0 )
            logf_( "userInfo: %s", user_info.UTF8String );

        NSArray< NSString* >* symbols = exception.callStackSymbols;
        for ( NSUInteger i = 0; i < symbols.count; i++ )
            logf_( "  [%2lu] %s", static_cast< unsigned long >( i ), symbols[ i ].UTF8String );

        logf_( "--- native backtrace ---" );
        dump_backtrace( );
        logf_( "--- entitlements ---" );
        logf_( "%s", entitlements_summary( ).UTF8String );

        NSString* report = [ NSString stringWithFormat:
                             @"%@\n%@\n\n--- entitlements ---\n%@\n\n--- tail of the log ---\n%@",
                             exception.name,
                             exception.reason ?: @"(no reason)",
                             entitlements_summary( ),
                             log_tail( ) ];

        present_report( report );
    }

    std::terminate_handler g_previous_terminate = nullptr;

    // The game dies on an ObjC exception that is rethrown through C++ frames,
    // which ends in std::terminate and never reaches NSSetUncaughtExceptionHandler.
    // The exception object is still in flight at this point, so libc++abi can
    // hand it over. dlsym rather than a direct call: an unresolved symbol would
    // make dyld refuse to load this dylib at all.
    void log_primary_exception( )
    {
        typedef void* ( *primary_fn )( );

        static primary_fn current_primary =
            reinterpret_cast< primary_fn >( dlsym( RTLD_DEFAULT, "__cxa_current_primary_exception" ) );
        if ( !current_primary )
        {
            logf_( "primary exception: <no __cxa_current_primary_exception>" );
            return;
        }

        void* object = current_primary( );
        if ( !object )
        {
            logf_( "primary exception: <empty>" );
            return;
        }

        @try
        {
            id exception = ( __bridge id )object;
            if ( [ exception isKindOfClass: [ NSException class ] ] )
            {
                NSException* ns = exception;
                logf_( "primary exception: %s: %s",
                       ns.name.UTF8String ?: "?", ns.reason.UTF8String ?: "(no reason)" );

                NSArray< NSString* >* symbols = ns.callStackSymbols;
                for ( NSUInteger i = 0; i < symbols.count; i++ )
                    logf_( "  [%2lu] %s", static_cast< unsigned long >( i ), symbols[ i ].UTF8String );
            }
            else
            {
                logf_( "primary exception object: %s", [ exception description ].UTF8String );
            }
        }
        @catch ( NSException* exception )
        {
            logf_( "primary exception unreadable: %s", exception.reason.UTF8String ?: "?" );
        }
    }

    void on_terminate( )
    {
        logf_( "" );
        logf_( "=== std::terminate (thread %s)",
               [ NSThread isMainThread ] ? "main" : "background" );

        log_primary_exception( );
        dump_backtrace( );

        logf_( "--- stack symbols ---" );
        for ( NSString* line in [ NSThread callStackSymbols ] )
            logf_( "%s", line.UTF8String );

        present_report( crash_report( @"std::terminate" ) );

        std::terminate_handler previous = g_previous_terminate;
        g_previous_terminate = nullptr;
        if ( previous )
            previous( );

        abort( );
    }

    void on_signal( int signal_number )
    {
        logf_( "=== SIGNAL %d (%s)", signal_number, strsignal( signal_number ) );
        dump_backtrace( );

        // Memory faults get no window: the handler may fault again while UIKit
        // walks memory it cannot read. abort() from std::terminate is safe, and
        // it is the signal this app actually delivers.
        if ( signal_number == SIGABRT && !g_overlay_shown )
            present_report( crash_report( @"abort" ) );

        signal( signal_number, SIG_DFL );
        raise( signal_number );
    }

    void install_handlers( )
    {
        if ( g_installed )
            return;
        g_installed = true;

        NSSetUncaughtExceptionHandler( &on_uncaught );

        g_previous_terminate = std::set_terminate( &on_terminate );

        static const int k_signals[ ] = { SIGABRT, SIGSEGV, SIGBUS, SIGILL, SIGFPE };
        for ( int signal_number : k_signals )
            signal( signal_number, &on_signal );
    }

    // --- milestones ------------------------------------------------------
    //
    // Records how far the app got. If the log ends after "main queue" and
    // before "didFinishLaunching", the crash is in early init; if it ends after
    // "didBecomeActive", it is a timer or a network callback. That is exactly
    // the distinction the .ips could not answer.
    void observe( )
    {
        NSNotificationCenter* center = [ NSNotificationCenter defaultCenter ];
        NSArray< NSString* >* events = @[
            UIApplicationDidFinishLaunchingNotification,
            UIApplicationDidBecomeActiveNotification,
            UIApplicationWillResignActiveNotification,
            UIApplicationDidEnterBackgroundNotification,
            UIWindowDidBecomeVisibleNotification,
            UIApplicationDidReceiveMemoryWarningNotification,
        ];

        for ( NSString* name in events )
        {
            [ center addObserverForName: name
                                 object: nil
                                  queue: nil
                             usingBlock: ^( NSNotification* note ) {
                logf_( "event %s", note.name.UTF8String );
            } ];
        }
    }
} // namespace

__attribute__( ( constructor ) ) static void diag_hook_init( )
{
    // Belt and braces: if the loader ever calls the initialiser twice, the
    // second pass must not append a second copy of the header.
    static bool ran = false;
    if ( ran )
        return;
    ran = true;

    open_log( );

    NSBundle* bundle = [ NSBundle mainBundle ];
    UIDevice* device = [ UIDevice currentDevice ];

    logf_( "" );
    logf_( "=== diag loaded pid=%d at %s", getpid( ), NSDate.date.description.UTF8String );
    logf_( "app: %s %s (%s)", bundle.bundleIdentifier.UTF8String ?: "?",
           [ bundle objectForInfoDictionaryKey: @"CFBundleShortVersionString" ] ?: @"?",
           [ bundle objectForInfoDictionaryKey: @"CFBundleVersion" ] ?: @"?" );
    logf_( "os: %s %s", device.systemName.UTF8String, device.systemVersion.UTF8String );
    struct utsname machine { };
    logf_( "device: %s (%s)", device.model.UTF8String,
           uname( &machine ) == 0 ? machine.machine : "?" );
    logf_( "home: %s", getenv( "HOME" ) ?: "?" );
    logf_( "log: %s", g_path );
    logf_( "%s", entitlements_summary( ).UTF8String );

    install_handlers( );

    // Foundation is usable at constructor time, but UIKit and the run loop are
    // not; the milestones and the heartbeat are therefore dispatched.
    dispatch_async( dispatch_get_main_queue( ), ^{
        logf_( "main queue reached" );
        install_handlers( );
        observe( );
    } );

    static const double k_beats[ ] = { 0.5, 1.0, 2.0, 3.0, 4.0, 6.0, 9.0 };
    for ( double seconds : k_beats )
    {
        dispatch_after( dispatch_time( DISPATCH_TIME_NOW, static_cast< int64_t >( seconds * NSEC_PER_SEC ) ),
                        dispatch_get_main_queue( ), ^{
            logf_( "alive t=%.1fs", seconds );
        } );
    }
}
