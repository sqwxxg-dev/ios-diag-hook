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
                             @"%@\n%@\n\n--- entitlements ---\n%@\n\n--- log ---\n%@/diag.log",
                             exception.name,
                             exception.reason ?: @"(no reason)",
                             entitlements_summary( ),
                             [ NSString stringWithUTF8String: getenv( "HOME" ) ?: "/var/mobile" ] ];

        show_overlay( report );
    }

    std::terminate_handler g_previous_terminate = nullptr;

    void on_terminate( )
    {
        logf_( "=== std::terminate (isolate thread %s)",
               [ NSThread isMainThread ] ? "main" : "background" );
        dump_backtrace( );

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

static void diag_hook_init( );

// dyld walks __DATA,__mod_init_func for every image type, dylibs included.
// `__attribute__((constructor))` alone is not enough of a guarantee: recent
// ld64 folds the entry into __TEXT,__init_offsets, and that table is not read
// for a non-executable image on every dyld build. Registering the pointer by
// hand costs nothing and removes the question.
__attribute__( ( used, section( "__DATA,__mod_init_func" ) ) )
static void ( *const diag_hook_ctor )( ) = &diag_hook_init;

__attribute__( ( constructor ) ) static void diag_hook_init( )
{
    // Both tables may end up being executed; the second call must do nothing.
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
