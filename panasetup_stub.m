// Native Cocoa stub for PanaSetup.app.
// Launches the server (panasetup.py) as a child process, opens the browser,
// and RELIABLY stops the server when the application quits:
//   • Cmd-Q / Dock → "Quit"        → applicationWillTerminate → SIGTERM to the server;
//   • Force Quit (SIGKILL)         → the server itself notices that the parent died (--watch-parent).
// Build: clang -fobjc-arc -framework Cocoa -o PanaSetup panasetup_stub.m
#import <Cocoa/Cocoa.h>
#import <crt_externs.h>
#import <spawn.h>
#import <signal.h>
#import <fcntl.h>
#import <unistd.h>

static pid_t gServer = 0;
static NSString *kURL = @"http://127.0.0.1:8770/";

@interface AppDelegate : NSObject <NSApplicationDelegate>
@end

@implementation AppDelegate

- (void)applicationDidFinishLaunching:(NSNotification *)note {
    NSString *res = [[NSBundle mainBundle] resourcePath];
    NSString *py = [res stringByAppendingPathComponent:@"panasetup.py"];

    const char *argv[] = {"/usr/bin/python3", [py fileSystemRepresentation],
                          "--no-open", "--watch-parent", NULL};

    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addopen(&fa, STDOUT_FILENO, "/tmp/panasetup.log",
                                     O_WRONLY | O_CREAT | O_TRUNC, 0644);
    posix_spawn_file_actions_adddup2(&fa, STDOUT_FILENO, STDERR_FILENO);

    pid_t pid = 0;
    int rc = posix_spawn(&pid, "/usr/bin/python3", &fa, NULL,
                         (char *const *)argv, *_NSGetEnviron());
    posix_spawn_file_actions_destroy(&fa);
    if (rc == 0) gServer = pid;

    if (getenv("PANASETUP_NOBROWSER")) return;   // for automated tests: do not open the browser

    // Wait for the server to be ready and open the browser (in the background, without blocking the UI).
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSURL *url = [NSURL URLWithString:kURL];
        for (int i = 0; i < 30; i++) {
            NSURLRequest *r = [NSURLRequest requestWithURL:url
                                               cachePolicy:NSURLRequestReloadIgnoringCacheData
                                           timeoutInterval:1.0];
            NSURLResponse *resp = nil;
            [NSURLConnection sendSynchronousRequest:r returningResponse:&resp error:NULL];
            if (resp) break;
            usleep(300000);
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            [[NSWorkspace sharedWorkspace] openURL:url];
        });
    });
}

- (void)applicationWillTerminate:(NSNotification *)note {
    if (gServer > 0) kill(gServer, SIGTERM);
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender {
    return NO;
}

@end

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyRegular];

        // Minimal menu so that Cmd-Q works.
        NSMenu *bar = [[NSMenu alloc] init];
        NSMenuItem *appItem = [[NSMenuItem alloc] init];
        [bar addItem:appItem];
        [app setMainMenu:bar];
        NSMenu *appMenu = [[NSMenu alloc] init];
        [appMenu addItemWithTitle:@"Quit PanaSetup"
                           action:@selector(terminate:)
                    keyEquivalent:@"q"];
        [appItem setSubmenu:appMenu];

        AppDelegate *del = [[AppDelegate alloc] init];
        [app setDelegate:del];
        [app run];
    }
    return 0;
}
